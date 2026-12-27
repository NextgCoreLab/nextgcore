//! SEPP N32c Handler Functions
//!
//! Port of src/sepp/n32c-handler.c - Security capability request/response handlers

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::context::{
    normalized_sepp_fqdn, sepp_self, PlmnId, SecurityCapability, SecurityCapabilityConfig, SeppNode,
};
use crate::intermediary::{modifiable_ies, Intermediaries};
use crate::prins::{add_key, IeLocation, VerifyingKeys, MAX_KEYS};
use crate::protection_policy::{check_peer_policy, select_protection_policy};
use nextgcore_sbi::server::DEFAULT_MAX_REQUEST_BODY_SIZE;

/// Security capability request data (from OpenAPI SecNegotiateReqData)
#[derive(Debug, Clone, Default)]
pub struct SecNegotiateReqData {
    /// Sender FQDN
    pub sender: String,
    /// Supported security capabilities
    pub supported_sec_capability_list: Vec<SecurityCapability>,
    /// Whether 3GPP-SBI-Target-apiRoot is supported
    pub target_apiroot_supported: bool,
    /// PLMN ID list
    pub plmn_id_list: Vec<PlmnId>,
    /// Target PLMN ID
    pub target_plmn_id: Option<PlmnId>,
    /// Supported features
    pub supported_features: Option<String>,
}

/// Security capability response data (from OpenAPI SecNegotiateRspData)
#[derive(Debug, Clone, Default)]
pub struct SecNegotiateRspData {
    /// Sender FQDN
    pub sender: String,
    /// Selected security capability
    pub selected_sec_capability: SecurityCapability,
    /// Whether 3GPP-SBI-Target-apiRoot is supported
    pub target_apiroot_supported: bool,
    /// PLMN ID list
    pub plmn_id_list: Vec<PlmnId>,
    /// Supported features
    pub supported_features: Option<String>,
}

/// Whether two FQDNs name one SEPP: without case or a trailing dot, as its
/// certificate is compared.
fn same_sepp(a: &str, b: &str) -> bool {
    normalized_sepp_fqdn(a) == normalized_sepp_fqdn(b)
}

/// The security mechanisms this SEPP has for peer SEPP `fqdn`.
fn own_capabilities(fqdn: &str) -> Result<SecurityCapabilityConfig, String> {
    let ctx = sepp_self();
    let context = ctx.read().map_err(|_| "context poisoned")?;
    Ok(context.security_with(fqdn))
}

/// Handle security capability request from peer SEPP
/// Port of sepp_n32c_handshake_handle_security_capability_request
///
/// Binds `req_data.plmn_id_list` to the node as it is: the caller has already
/// replaced the peer's claim by what [`crate::peer_policy::PeerPolicy`] allows.
pub fn handle_security_capability_request(
    node: &mut SeppNode,
    req_data: &SecNegotiateReqData,
) -> Result<(), String> {
    // Validate sender
    if req_data.sender.is_empty() {
        return Err("No SecNegotiateReqData.sender".to_string());
    }

    // Verify sender matches receiver
    if !same_sepp(&req_data.sender, &node.receiver) {
        return Err(format!(
            "FQDN mismatch: expected [{}], got [{}]",
            node.receiver,
            crate::prins::logged_fqdn(&req_data.sender)
        ));
    }

    // Validate supported security capabilities
    if req_data.supported_sec_capability_list.is_empty() {
        return Err("No supported_sec_capability_list".to_string());
    }

    // Check for supported capabilities
    let mut tls = false;
    let mut prins = false;
    let mut none = false;

    for cap in &req_data.supported_sec_capability_list {
        match cap {
            SecurityCapability::Tls => tls = true,
            SecurityCapability::Prins => prins = true,
            SecurityCapability::None => none = true,
            _ => {}
        }
    }

    // Get our security capability configuration
    let ours = own_capabilities(&node.receiver)?;

    // Negotiate security scheme per TS 29.573 sec 6.1.5.2: select the
    // highest-priority mutually supported capability, TLS > PRINS > NONE. The
    // local policy can leave one mechanism for the peer (TS 33.501 §13.5).
    // NONE is only selected when the peer offers nothing better (a
    // peer offering only NONE is requesting termination).
    if tls && ours.tls {
        node.negotiated_security_scheme = SecurityCapability::Tls;
    } else if prins && ours.prins {
        node.negotiated_security_scheme = SecurityCapability::Prins;
    } else if none && !tls && !prins {
        node.negotiated_security_scheme = SecurityCapability::None;
    } else {
        return Err("No mutually supported security capability".to_string());
    }

    // Set target API root support
    node.target_apiroot_supported = req_data.target_apiroot_supported;

    // Copy PLMN IDs
    node.plmn_ids.clear();
    for plmn_id in &req_data.plmn_id_list {
        node.add_plmn_id(plmn_id.clone());
    }

    // Set target PLMN ID if present
    if let Some(ref target_plmn_id) = req_data.target_plmn_id {
        node.set_target_plmn_id(target_plmn_id.clone());
    }

    // Parse supported features
    if let Some(ref features_str) = req_data.supported_features {
        if let Ok(features) = u64::from_str_radix(features_str, 16) {
            node.supported_features &= features;
        }
    } else {
        node.supported_features = 0;
    }

    log::info!(
        "[{}] Security capability negotiated: {:?}",
        node.receiver,
        node.negotiated_security_scheme
    );

    Ok(())
}

/// Handle security capability response from peer SEPP
/// Port of sepp_n32c_handshake_handle_security_capability_response
///
/// `offered` is the `supportedSecCapabilityList` of the request it answers.
/// As [`handle_security_capability_request`]: `rsp_data.plmn_id_list` is already
/// the authorized list.
pub fn handle_security_capability_response(
    node: &mut SeppNode,
    offered: &[SecurityCapability],
    rsp_data: &SecNegotiateRspData,
) -> Result<(), String> {
    // Validate sender
    if rsp_data.sender.is_empty() {
        return Err("No SecNegotiateRspData.sender".to_string());
    }

    // Verify sender matches receiver
    if !same_sepp(&rsp_data.sender, &node.receiver) {
        return Err(format!(
            "FQDN mismatch: expected [{}], got [{}]",
            node.receiver,
            crate::prins::logged_fqdn(&rsp_data.sender)
        ));
    }

    // Validate selected security capability
    if rsp_data.selected_sec_capability == SecurityCapability::Null {
        return Err("No selected_sec_capability".to_string());
    }

    // The peer selects one of the mechanisms that it was offered. NONE is one
    // only when this SEPP ends the security, not an answer to TLS or PRINS.
    if !offered.contains(&rsp_data.selected_sec_capability) {
        return Err(format!(
            "the peer SEPP selected {:?}, which this SEPP did not offer",
            rsp_data.selected_sec_capability
        ));
    }

    // Set negotiated security scheme
    node.negotiated_security_scheme = rsp_data.selected_sec_capability;

    // Set target API root support
    node.target_apiroot_supported = rsp_data.target_apiroot_supported;

    // Copy PLMN IDs
    node.plmn_ids.clear();
    for plmn_id in &rsp_data.plmn_id_list {
        node.add_plmn_id(plmn_id.clone());
    }

    // Parse supported features
    if let Some(ref features_str) = rsp_data.supported_features {
        if let Ok(features) = u64::from_str_radix(features_str, 16) {
            node.supported_features &= features;
        }
    } else {
        node.supported_features = 0;
    }

    log::info!(
        "[{}] Security capability response: {:?}",
        node.receiver,
        node.negotiated_security_scheme
    );

    Ok(())
}

// ============================================================================
// Exchange-params (N32-c phase 2, TS 29.573 sec 6.1.5.3) and
// N32-f session-key establishment (TS 33.501 sec 13.2)
// ============================================================================

/// Security parameter exchange request (SecParamExchReqData).
///
/// Per TS 33.501 §13.2.4.4.1 the PRINS N32-f key hierarchy is derived from the
/// N32-c TLS connection's 64-octet RFC 5705 master exporter (see
/// [`derive_n32f_key_material`]). Both SEPPs export that secret from the N32-c
/// TLS connection; it is NEVER carried in this message, so there is no
/// `keyNonce`. The public keys of the roaming intermediaries of each SEPP are, as
/// they verify the modificationsBlock entries (TS 33.501 §13.2.4.6).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecParamExchReqData {
    /// `sender` FQDN — **optional** (`TS29573_N32_Handshake.yaml:422-455` lists
    /// `required: [n32fContextId]` only).
    ///
    /// It was a bare `String`, which made it mandatory twice over: serde failed the
    /// whole parse when the member was absent, and the handler additionally refused
    /// an empty one with `MANDATORY_IE_INCORRECT` → 400. A spec-valid
    /// `exchange-params` request that simply omits it was over-rejected.
    ///
    /// When absent, the peer's FQDN is taken from the N32-c association the request
    /// arrived on (`node.receiver`) — which is who the sender must be anyway, so the
    /// fallback is not a guess.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender: Option<String>,
    /// N32-f context ID allocated by the requester
    pub n32f_context_id: String,
    /// Supported JWE cipher suites, preference-ordered
    #[serde(default)]
    pub jwe_cipher_suite_list: Vec<String>,
    /// Supported JWS cipher suites, preference-ordered
    #[serde(default)]
    pub jws_cipher_suite_list: Vec<String>,
    /// Requester's protection policy (apiIeMappingList + dataTypeEncPolicy)
    /// to be negotiated with the responder (TS 29.573 §6.1.5.2.4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protection_policy_info: Option<ProtectionPolicy>,
    /// Named security profiles the requester supports (opaque identifiers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sec_profiles: Option<Vec<String>>,
    /// Raw public keys and certificates of the RIs on the requester's side (TS
    /// 29.573 §6.1.5.2.15). This SEPP has none and leaves it out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipx_provider_sec_info_list: Option<Vec<IpxProviderSecInfo>>,
}

/// Security parameter exchange response (SecParamExchRspData)
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecParamExchRspData {
    /// `sender` FQDN — **optional**, same as the request (`SecParamExchRspData`
    /// lists `required: [n32fContextId]` only). Fixed alongside the request because
    /// it is the identical defect on the mirror path: leaving it mandatory would
    /// still fail parameter exchange against a conformant peer, just on the response
    /// leg instead of the request leg.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender: Option<String>,
    /// N32-f context ID allocated by the responder
    pub n32f_context_id: String,
    /// Selected JWE cipher suite, in the answer to a request with cipher suites
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_jwe_cipher_suite: Option<String>,
    /// Selected JWS cipher suite, in the same way
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_jws_cipher_suite: Option<String>,
    /// The protection policy selected by the responder (intersection of the
    /// requester's policy with local capability; TS 29.573 §6.1.5.2.6).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sel_protection_policy_info: Option<ProtectionPolicy>,
    /// The security profiles selected by the responder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sel_sec_profiles: Option<Vec<String>>,
    /// The same on the responder's side.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipx_provider_sec_info_list: Option<Vec<IpxProviderSecInfo>>,
}

// ============================================================================
// Protection policy IEs (TS 29.573 §6.1.5.2.15 ProtectionPolicy, §6.1.5.2.17
// ApiIeMapping, §6.1.5.2.16 IeInfo, §6.1.5.2.18 IpxProviderSecInfo)
// ============================================================================

/// Kind of IE for the data-type encryption policy (TS 29.573 `IeType`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IeType {
    Ueid,
    Location,
    KeyMaterial,
    AuthenticationMaterial,
    AuthorizationToken,
    RecursiveNonLeaf,
    Other,
    Nonsensitive,
    /// A type that the specification does not have; the schema allows any string.
    #[serde(untagged)]
    Unknown(String),
}

/// Protection & modification policy for a single IE (TS 29.573 `IeInfo`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IeInfo {
    /// Location of the IE in the HTTP message.
    pub ie_loc: IeLocation,
    /// Kind of the IE (drives whether `dataTypeEncPolicy` encrypts it).
    pub ie_type: IeType,
    /// The IE in a request: the RFC 6901 pointer of an attribute of the body, or the
    /// name of a header, a query parameter or a variable of the path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub req_ie: Option<String>,
    /// The IE in an answer, in the same way.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rsp_ie: Option<String>,
    /// Whether an IPX may modify the IE.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_modifiable: Option<bool>,
    /// The IPX providers that may modify it, when not all may.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_modifiable_by_ipx: Option<BTreeMap<String, bool>>,
    /// The pointer of the ancestor of a recursive IE.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ancestor_ie: Option<String>,
}

/// Which service operation an [`ApiIeMapping`] is for (TS 29.573 Table
/// 6.1.5.2.9-1).
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum ApiSignature {
    /// `{apiRoot}/nudm-sdm/v2/{supi}/am-data`: only the version is resolved.
    Uri(String),
    /// `CallbackName`, with a value of TS 29.500 Annex B.
    #[serde(rename_all = "camelCase")]
    Callback { callback_type: String },
}

/// API URI → IE mapping the protection policy applies to (TS 29.573
/// `ApiIeMapping`). `IeList` keeps the spec's (non-conventional) field name.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiIeMapping {
    pub api_signature: ApiSignature,
    /// HTTP method the mapping applies to.
    pub api_method: String,
    /// IEs of this API and their protection policy.
    #[serde(rename = "IeList")]
    pub ie_list: Vec<IeInfo>,
}

/// Protection policy negotiated between SEPPs (TS 29.573 `ProtectionPolicy`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtectionPolicy {
    /// API → IE mapping the policy applies to (required, minItems 1).
    pub api_ie_mapping_list: Vec<ApiIeMapping>,
    /// IE types to encrypt across all mapped APIs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_type_enc_policy: Option<Vec<IeType>>,
}

/// Security information of an IPX/RI on the N32-f path (TS 29.573
/// `IpxProviderSecInfo`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IpxProviderSecInfo {
    /// IPX provider identity (FQDN).
    pub ipx_provider_id: String,
    /// Raw public keys (e.g. JWK / PEM) the IPX signs modificationsBlock with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_public_key_list: Option<Vec<String>>,
    /// X.509 certificates of the IPX.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_list: Option<Vec<String>>,
}

/// JWE cipher suites this SEPP supports, preference-ordered (TS 33.501
/// §13.2.4.9 / TS 33.210): at least A128GCM and A256GCM. A256GCM is preferred.
pub const SUPPORTED_JWE_SUITES: &[&str] = &["A256GCM", "A128GCM"];
/// JWS cipher suites this SEPP supports (TS 33.501 §13.2.4.9): the N32-f
/// modificationsBlock JWS profile mandates ES256 ONLY. HS256 is deliberately
/// NOT advertised — the modificationsBlock is signed/verified with the
/// asymmetric ES256 key (TS 33.501 §13.2.4.6); a symmetric suite would make
/// every entry forgeable by either peer. A peer offering no ES256 is rejected.
pub const SUPPORTED_JWS_SUITES: &[&str] = &["ES256"];

/// Length of the N32 master key (the RFC 5705 exporter secret) we derive the
/// N32-f key hierarchy from (TS 33.501 §13.2.4.4.1). A 64-octet master is a
/// valid HKDF PRK (>= HashLen for SHA-256).
pub const N32F_EXPORTER_SECRET_LEN: usize = 64;

/// Production-strict gate for the deterministic no-TLS key-derivation fallback
/// (sepp-10). `false` by default: in production the N32-f master key MUST come
/// from the N32-c TLS RFC 5705 exporter (label `EXPORTER_3GPP_N32_MASTER`,
/// Length=64) per TS 33.501 §13.2.4.4.1; with no exporter secret the
/// exchange-params flow fails. It is enabled only for plaintext lab/test
/// transports (the integration test passes `--allow-insecure-no-tls`).
static ALLOW_INSECURE_NO_TLS: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Enable/disable the no-TLS key-derivation fallback (LAB/TEST ONLY).
pub fn set_allow_insecure_no_tls(allow: bool) {
    ALLOW_INSECURE_NO_TLS.store(allow, std::sync::atomic::Ordering::SeqCst);
}

/// Whether the no-TLS fallback is permitted (default `false` = strict).
pub fn allow_insecure_no_tls() -> bool {
    ALLOW_INSECURE_NO_TLS.load(std::sync::atomic::Ordering::SeqCst)
}

/// Pick the first locally supported suite from the peer's list
pub fn select_cipher_suite(peer_list: &[String], ours: &[&str]) -> Option<String> {
    ours.iter()
        .find(|s| peer_list.iter().any(|p| p == *s))
        .map(|s| s.to_string())
}

/// Role of this SEPP in the N32-c handshake. It selects which half of the
/// N32-f key hierarchy this SEPP uses to PROTECT the messages it originates
/// (TS 33.501 §13.2.4.4.1): the handshake initiator uses the "parallel" key
/// set, the responder uses the "reverse" set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum N32fRole {
    /// N32-c exchange-params requester → "parallel" key set
    Initiator,
    /// N32-c exchange-params responder → "reverse" key set
    Responder,
}

impl N32fRole {
    /// The peer's role (the originator of inbound messages we unprotect).
    pub fn opposite(self) -> Self {
        match self {
            N32fRole::Initiator => N32fRole::Responder,
            N32fRole::Responder => N32fRole::Initiator,
        }
    }
}

/// Direction of an N32-f message relative to the SBI exchange it carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum N32fDirection {
    Request,
    Response,
}

/// The full N32-f key hierarchy derived from the 64-octet N32 master key
/// (TS 33.501 §13.2.4.4.1). Four 256-bit session keys + four 64-bit IV salts,
/// one (key, salt) pair per (role, direction). Both SEPPs derive an identical
/// `N32fKeyMaterial` because the master is shared (RFC 5705 exporter) and the
/// N32-f context ID is canonical (`{initiator}-{responder}`).
///
/// Every copy is overwritten when it is dropped.
#[derive(Clone, PartialEq, Eq)]
pub struct N32fKeyMaterial {
    /// Initiator-originated request: (key, iv_salt)
    pub parallel_req: ([u8; 32], [u8; 8]),
    /// Initiator-originated response: (key, iv_salt)
    pub parallel_resp: ([u8; 32], [u8; 8]),
    /// Responder-originated request: (key, iv_salt)
    pub reverse_req: ([u8; 32], [u8; 8]),
    /// Responder-originated response: (key, iv_salt)
    pub reverse_resp: ([u8; 32], [u8; 8]),
}

impl std::fmt::Debug for N32fKeyMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("N32fKeyMaterial(redacted)")
    }
}

impl Drop for N32fKeyMaterial {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for (key, salt) in [
            &mut self.parallel_req,
            &mut self.parallel_resp,
            &mut self.reverse_req,
            &mut self.reverse_resp,
        ] {
            key.zeroize();
            salt.zeroize();
        }
    }
}

impl N32fKeyMaterial {
    /// Select the (session key, IV salt) for a message ORIGINATED by a SEPP
    /// acting in `originator_role`, travelling in `direction`. The sender
    /// passes its own role; the receiver passes the peer's role (so both ends
    /// of one message select the same pair).
    pub fn select(
        &self,
        originator_role: N32fRole,
        direction: N32fDirection,
    ) -> (&[u8; 32], &[u8; 8]) {
        let pair = match (originator_role, direction) {
            (N32fRole::Initiator, N32fDirection::Request) => &self.parallel_req,
            (N32fRole::Initiator, N32fDirection::Response) => &self.parallel_resp,
            (N32fRole::Responder, N32fDirection::Request) => &self.reverse_req,
            (N32fRole::Responder, N32fDirection::Response) => &self.reverse_resp,
        };
        (&pair.0, &pair.1)
    }
}

/// N32-KDF (TS 33.501 §13.2.4.4.1): HKDF-Expand ONLY. The 64-octet N32 master
/// from the N32-c TLS RFC 5705 exporter is already a uniformly-random PRK, so
/// the Extract step is skipped (`from_prk`) and only Expand is applied with
/// `info = "N32" || n32_context_id || label`.
fn n32_kdf(master: &[u8], n32_context_id: &str, label: &str, out: &mut [u8]) {
    use hkdf::Hkdf;
    use sha2::Sha256;
    let hk = Hkdf::<Sha256>::from_prk(master).expect("master >= 32 bytes (PRK length)");
    let info = [
        b"N32".as_slice(),
        n32_context_id.as_bytes(),
        label.as_bytes(),
    ]
    .concat();
    hk.expand(&info, out)
        .expect("valid HKDF-SHA256 Expand output length");
}

/// Derive the four N32-f session keys and four IV salts from the 64-octet
/// master via the N32-KDF (TS 33.501 §13.2.4.4.1). `n32_context_id` is the
/// canonical, shared N32-f context identifier (`{initiator}-{responder}`) so
/// both SEPPs derive identical material.
pub fn derive_n32f_key_material(master: &[u8], n32_context_id: &str) -> N32fKeyMaterial {
    let key = |label: &str| -> [u8; 32] {
        let mut out = [0u8; 32];
        n32_kdf(master, n32_context_id, label, &mut out);
        out
    };
    let salt = |label: &str| -> [u8; 8] {
        let mut out = [0u8; 8];
        n32_kdf(master, n32_context_id, label, &mut out);
        out
    };
    N32fKeyMaterial {
        parallel_req: (
            key("parallel_request_key"),
            salt("parallel_request_iv_salt"),
        ),
        parallel_resp: (
            key("parallel_response_key"),
            salt("parallel_response_iv_salt"),
        ),
        reverse_req: (key("reverse_request_key"), salt("reverse_request_iv_salt")),
        reverse_resp: (
            key("reverse_response_key"),
            salt("reverse_response_iv_salt"),
        ),
    }
}

/// Canonical, shared N32-f context identifier used to bind the key hierarchy:
/// `{initiator_ctx}-{responder_ctx}`. Both peers build the same value (it is
/// also the JOSE `kid`), so they derive identical key material.
pub fn canonical_n32f_context_id(ctx_id_initiator: &str, ctx_id_responder: &str) -> String {
    format!("{ctx_id_initiator}-{ctx_id_responder}")
}

/// Deterministic, context-bound no-TLS fallback master key (LAB/TEST ONLY,
/// sepp-10). Identical on both ends because the context-ID pair is mirrored;
/// domain-separated from any real RFC 5705 exporter secret. SHA-512 yields
/// exactly 64 octets, a valid HKDF PRK for the N32-KDF. NOT a security
/// boundary — only used when `allow_insecure_no_tls()` is set.
fn no_tls_fallback(ctx_id_initiator: &str, ctx_id_responder: &str) -> Vec<u8> {
    use sha2::{Digest, Sha512};
    let mut input = b"N32f-no-tls-fallback".to_vec();
    let (lo, hi) = if ctx_id_initiator <= ctx_id_responder {
        (ctx_id_initiator, ctx_id_responder)
    } else {
        (ctx_id_responder, ctx_id_initiator)
    };
    input.extend_from_slice(lo.as_bytes());
    input.push(b'|');
    input.extend_from_slice(hi.as_bytes());
    Sha512::digest(&input).to_vec()
}

/// Resolve the 64-octet N32 master used to derive the N32-f key hierarchy with
/// `peer_fqdn` (TS 33.501 §13.2.4.4.1): `secret`, the RFC 5705 secret of the TLS
/// connection that carried the parameter exchange (label
/// `EXPORTER_3GPP_N32_MASTER`, Length=64). When absent:
/// - if `allow_fallback` (lab/test transport) → the deterministic,
///   context-bound [`no_tls_fallback`] so both peers still agree;
/// - otherwise (production, sepp-10) → `Err` so the exchange-params flow fails
///   cleanly (mapped to `UNAVAILABLE_PRINS_CONTEXT`). The no-TLS path is thus
///   unreachable in a default (strict) build.
fn resolve_exporter_secret(
    secret: Option<&[u8]>,
    peer_fqdn: &str,
    ctx_id_initiator: &str,
    ctx_id_responder: &str,
    allow_fallback: bool,
) -> Result<Vec<u8>, String> {
    if let Some(secret) = secret {
        log::debug!("[{peer_fqdn}] N32-f key derived from N32-c TLS exporter (TS 33.501)");
        return Ok(secret.to_vec());
    }
    if allow_fallback {
        log::warn!(
            "[{peer_fqdn}] no N32-c TLS exporter secret; deriving N32-f key \
             hierarchy from context-bound fallback (allow_insecure_no_tls; LAB/TEST)"
        );
        return Ok(no_tls_fallback(ctx_id_initiator, ctx_id_responder));
    }
    Err(format!(
        "[{peer_fqdn}] UNAVAILABLE_PRINS_CONTEXT: no N32-c TLS RFC 5705 exporter \
         secret and the no-TLS fallback is disabled (production strict); cannot \
         derive the N32-f key hierarchy"
    ))
}

/// Why a parameter exchange gives no context: the request or the answer of the peer
/// is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExchangeParamsError {
    /// No PRINS was negotiated with the SEPP that asks.
    NotNegotiated(String),
    /// The offered parameters and the local ones have nothing in common.
    Mismatch(String),
    /// An exchange without cipher suites is for a context that is not there.
    NoContext,
    /// A key or certificate in `ipxProviderSecInfoList` cannot be read.
    BadSecurityInfo(String),
    /// This SEPP cannot make the context: no FQDN or no TLS exporter secret.
    Local(String),
}

impl ExchangeParamsError {
    /// The status code and cause of the answer (TS 29.573 Table 6.1.6.3-1, TS
    /// 29.500 Table 5.2.7.2-1).
    pub fn status_and_cause(&self) -> (u16, &'static str) {
        match self {
            Self::NotNegotiated(_) => (403, "NEGOTIATION_NOT_ALLOWED"),
            Self::Mismatch(_) => (409, "REQUESTED_PARAM_MISMATCH"),
            Self::NoContext => (404, "CONTEXT_NOT_FOUND"),
            Self::BadSecurityInfo(_) => (400, "OPTIONAL_IE_INCORRECT"),
            Self::Local(_) => (500, "SYSTEM_FAILURE"),
        }
    }
}

impl std::fmt::Display for ExchangeParamsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotNegotiated(detail)
            | Self::Mismatch(detail)
            | Self::BadSecurityInfo(detail)
            | Self::Local(detail) => f.write_str(detail),
            Self::NoContext => f.write_str("Unknown n32fContextId"),
        }
    }
}

/// The SEPP that sent a parameter exchange to this one: the peer of `node`, with
/// which PRINS is negotiated.
fn sender_of_request(
    node: &SeppNode,
    req: &SecParamExchReqData,
) -> Result<String, ExchangeParamsError> {
    // `sender` is optional: absent means "the peer this association is with".
    // Present-and-different is still a mismatch, because a body naming a third party
    // on an established association is either misrouted or an impersonation attempt.
    let sender = match req.sender.as_deref().filter(|s| !s.is_empty()) {
        Some(s) if !same_sepp(s, &node.receiver) => {
            return Err(ExchangeParamsError::NotNegotiated(format!(
                "FQDN mismatch: expected [{}], got [{}]",
                node.receiver,
                crate::prins::logged_fqdn(s)
            )));
        }
        _ => node.receiver.clone(),
    };
    if node.negotiated_security_scheme != SecurityCapability::Prins {
        return Err(ExchangeParamsError::NotNegotiated(
            "exchange-params requires negotiated PRINS".to_string(),
        ));
    }
    Ok(sender)
}

impl SecParamExchReqData {
    /// Whether this is an exchange of the protection policy or the security
    /// information list alone, for a context that is there (TS 29.573 §5.2.3.3,
    /// §5.2.3.4).
    pub fn is_update(&self) -> bool {
        self.jwe_cipher_suite_list.is_empty()
            && self.jws_cipher_suite_list.is_empty()
            && (self.protection_policy_info.is_some()
                || self.sec_profiles.is_some()
                || self.ipx_provider_sec_info_list.is_some())
    }
}

/// What an exchange without cipher suites changes in the context.
#[derive(Debug, Default)]
pub struct ParameterUpdate {
    /// For [`crate::context::N32fSecurityInfo::verifying_keys`].
    pub verifying_keys: Option<VerifyingKeys>,
    /// For [`crate::context::N32fSecurityInfo::modifiable`].
    pub modifiable: Option<Vec<ApiIeMapping>>,
}

/// Handle an exchange without cipher suites ([`SecParamExchReqData::is_update`]).
/// The answer has the parts that the request has. The update is for the context ([`crate::context::SeppContext::node_update_context`]).
/// After an error the old values stay.
pub fn handle_parameter_update(
    node: &SeppNode,
    req: &SecParamExchReqData,
) -> Result<(SecParamExchRspData, ParameterUpdate), ExchangeParamsError> {
    let sender = sender_of_request(node, req)?;
    let context = node
        .n32f_security
        .as_ref()
        .filter(|context| {
            let id = &context.peer_context_id;
            id.eq_ignore_ascii_case(&req.n32f_context_id)
        })
        .ok_or(ExchangeParamsError::NoContext)?;
    let mismatch = |detail: String| ExchangeParamsError::Mismatch(detail);
    let policy = req.protection_policy_info.as_ref();
    if policy.is_some() {
        check_peer_policy(&node.receiver, policy, &demanded_of(&node.receiver))
            .map_err(mismatch)?;
    } else if req.sec_profiles.is_some() {
        return Err(mismatch("no security profile is supported".to_string()));
    }
    let list = req.ipx_provider_sec_info_list.as_deref();
    let own = intermediaries_of(&node.receiver);
    let keys = keys_for_context(&sender, list, own.as_deref())?;
    let (local_fqdn, _) = local_identity().map_err(ExchangeParamsError::Local)?;
    let answer = SecParamExchRspData {
        sender: Some(local_fqdn),
        n32f_context_id: context.local_context_id.clone(),
        selected_jwe_cipher_suite: None,
        selected_jws_cipher_suite: None,
        sel_protection_policy_info: policy
            .map(|policy| select_protection_policy(Some(policy), own.as_deref())),
        sel_sec_profiles: None,
        ipx_provider_sec_info_list: list.and_then(|_| nodes_of(own.as_deref())),
    };
    check_size(node, &answer)?;
    let update = ParameterUpdate {
        verifying_keys: list.map(|_| keys),
        modifiable: policy.map(|policy| modifiable_ies(Some(policy))),
    };
    if let Some(modifiable) = &update.modifiable {
        compare_with_agreed(&node.receiver, own.as_deref(), modifiable);
    }
    Ok((answer, update))
}

/// TS 33.501 §13.2.3.6: a local warning if the modification policy of peer SEPP `fqdn` is
/// not the one that is configured for it.
fn compare_with_agreed(fqdn: &str, own: Option<&Intermediaries>, modifiable: &[ApiIeMapping]) {
    if let Some(mismatch) = own.and_then(|own| own.peer_policy_mismatch(modifiable)) {
        log::warn!(
            "[{fqdn}] the modification policy of the peer SEPP is not the peerModifiable of \
             --peer-intermediary: {mismatch}"
        );
    }
}

/// An answer that the peer SEPP would refuse for its size is not sent: the selected
/// policy has the entries of both SEPPs.
fn check_size(node: &SeppNode, answer: &SecParamExchRspData) -> Result<(), ExchangeParamsError> {
    let bytes = serde_json::to_vec(answer).map_or(usize::MAX, |body| body.len());
    if bytes > DEFAULT_MAX_REQUEST_BODY_SIZE {
        log::error!(
            "[{}] the protection policy of the peer SEPP is too large: the answer with the \
             selected policy has {bytes} bytes, and the limit is {DEFAULT_MAX_REQUEST_BODY_SIZE}",
            node.receiver
        );
        let detail = "protectionPolicyInfo is too large to select from";
        return Err(ExchangeParamsError::Mismatch(detail.to_string()));
    }
    Ok(())
}

/// Handle an exchange-params request (responder side). Selects cipher
/// suites, allocates a local N32-f context ID, derives and installs the
/// session key on `node`, and returns the response to send. `secret` is the
/// exporter secret of the TLS connection the request came on.
pub fn handle_exchange_params_request(
    node: &mut SeppNode,
    req: &SecParamExchReqData,
    secret: Option<&[u8]>,
) -> Result<SecParamExchRspData, ExchangeParamsError> {
    let sender = sender_of_request(node, req)?;

    let mismatch = |detail: &str| ExchangeParamsError::Mismatch(detail.to_string());
    let jwe = select_cipher_suite(&req.jwe_cipher_suite_list, SUPPORTED_JWE_SUITES)
        .ok_or_else(|| mismatch("No mutually supported JWE cipher suite"))?;
    let jws = select_cipher_suite(&req.jws_cipher_suite_list, SUPPORTED_JWS_SUITES)
        .ok_or_else(|| mismatch("No mutually supported JWS cipher suite"))?;

    let policy = req.protection_policy_info.as_ref();
    check_peer_policy(&node.receiver, policy, &demanded_of(&node.receiver))
        .map_err(|e| mismatch(&e))?;

    let (local_fqdn, _) = local_identity().map_err(ExchangeParamsError::Local)?;

    let own = intermediaries_of(&node.receiver);
    let answer = SecParamExchRspData {
        sender: Some(local_fqdn.clone()),
        n32f_context_id: crate::prins::generate_n32f_context_id(),
        selected_jwe_cipher_suite: Some(jwe.clone()),
        selected_jws_cipher_suite: Some(jws.clone()),
        sel_protection_policy_info: Some(select_protection_policy(policy, own.as_deref())),
        sel_sec_profiles: req.sec_profiles.clone(),
        ipx_provider_sec_info_list: nodes_of(own.as_deref()),
    };
    check_size(node, &answer)?;
    let local_context_id = answer.n32f_context_id.clone();

    // The keys that verify the modificationsBlock of this context's messages
    // (TS 33.501 §13.2.4.7).
    let list = req.ipx_provider_sec_info_list.as_deref();
    let verifying_keys = keys_for_context(&sender, list, own.as_deref())?;

    // TS 33.501 §13.2.4.4.1: derive the full N32-f key hierarchy from the
    // 64-octet N32 master (RFC 5705 exporter). The requester is the N32-c
    // initiator; we (the responder) use the "reverse" key set to protect the
    // messages we originate. The canonical context ID `{initiator}-{responder}`
    // makes both peers derive identical material.
    let master = resolve_exporter_secret(
        secret,
        &sender,
        &req.n32f_context_id,
        &local_context_id,
        allow_insecure_no_tls(),
    )
    .map(zeroize::Zeroizing::new)
    .map_err(ExchangeParamsError::Local)?;
    let n32_context_id = canonical_n32f_context_id(&req.n32f_context_id, &local_context_id);
    let key_material = derive_n32f_key_material(&master, &n32_context_id);
    let modifiable = modifiable_ies(policy);
    compare_with_agreed(&node.receiver, own.as_deref(), &modifiable);

    node.n32f_security = Some(crate::context::N32fSecurityInfo {
        local_context_id: local_context_id.clone(),
        peer_context_id: req.n32f_context_id.clone(),
        key_material,
        role: N32fRole::Responder,
        kid: n32_context_id,
        seq: Default::default(),
        jwe_cipher_suite: jwe.clone(),
        jws_cipher_suite: jws.clone(),
        verifying_keys,
        modifiable: Arc::new(modifiable),
    });

    log::info!(
        "[{}] N32-f params exchanged: jwe={jwe} jws={jws} local_ctx={local_context_id} peer_ctx={}",
        node.receiver,
        crate::prins::logged_id(&req.n32f_context_id)
    );

    Ok(answer)
}

/// Handle an exchange-params response (initiator side). Verifies the
/// selected suites, derives and installs the session key on `node`. `secret` is
/// the exporter secret of the TLS connection that carried the exchange. After an
/// error nothing of the answer is kept.
pub fn handle_exchange_params_response(
    node: &mut SeppNode,
    sent_req: &SecParamExchReqData,
    rsp: &SecParamExchRspData,
    secret: Option<&[u8]>,
) -> Result<(), ExchangeParamsError> {
    // Optional `sender`, same rule as the request leg.
    let sender = match rsp.sender.as_deref().filter(|s| !s.is_empty()) {
        Some(s) if !same_sepp(s, &node.receiver) => {
            return Err(ExchangeParamsError::NotNegotiated(format!(
                "FQDN mismatch: expected [{}], got [{}]",
                node.receiver,
                crate::prins::logged_fqdn(s)
            )));
        }
        _ => node.receiver.clone(),
    };
    // Both, as the request had cipher suites of both kinds.
    let selected = |kind: &str, suite: &Option<String>, supported: &[&str]| match suite {
        Some(suite) if supported.contains(&suite.as_str()) => Ok(suite.clone()),
        _ => Err(ExchangeParamsError::Mismatch(format!(
            "Peer selected no {kind} suite that this SEPP offers"
        ))),
    };
    let jwe = selected("JWE", &rsp.selected_jwe_cipher_suite, SUPPORTED_JWE_SUITES)?;
    let jws = selected("JWS", &rsp.selected_jws_cipher_suite, SUPPORTED_JWS_SUITES)?;

    let policy = rsp.sel_protection_policy_info.as_ref();
    check_peer_policy(&node.receiver, policy, &demanded_of(&node.receiver)).map_err(|e| {
        ExchangeParamsError::Mismatch(format!("the policy that the peer SEPP selected: {e}"))
    })?;

    // The keys that verify the modificationsBlock of this context's messages
    // (TS 33.501 §13.2.4.7).
    let own = intermediaries_of(&node.receiver);
    let list = rsp.ipx_provider_sec_info_list.as_deref();
    let verifying_keys = keys_for_context(&sender, list, own.as_deref())?;

    // TS 33.501 §13.2.4.4.1: derive the full N32-f key hierarchy from the
    // 64-octet N32 master (RFC 5705 exporter). We (the request sender) are the
    // N32-c initiator and use the "parallel" key set to protect the messages
    // we originate. The canonical context ID `{initiator}-{responder}` makes
    // both peers derive identical material.
    let master = resolve_exporter_secret(
        secret,
        &sender,
        &sent_req.n32f_context_id,
        &rsp.n32f_context_id,
        allow_insecure_no_tls(),
    )
    .map(zeroize::Zeroizing::new)
    .map_err(ExchangeParamsError::Local)?;
    let n32_context_id = canonical_n32f_context_id(&sent_req.n32f_context_id, &rsp.n32f_context_id);
    let key_material = derive_n32f_key_material(&master, &n32_context_id);
    let modifiable = modifiable_ies(policy);
    compare_with_agreed(&node.receiver, own.as_deref(), &modifiable);

    node.n32f_security = Some(crate::context::N32fSecurityInfo {
        local_context_id: sent_req.n32f_context_id.clone(),
        peer_context_id: rsp.n32f_context_id.clone(),
        key_material,
        role: N32fRole::Initiator,
        kid: n32_context_id,
        seq: Default::default(),
        jwe_cipher_suite: jwe.clone(),
        jws_cipher_suite: jws.clone(),
        verifying_keys,
        modifiable: Arc::new(modifiable),
    });

    log::info!(
        "[{}] N32-f params confirmed: jwe={jwe} jws={jws} local_ctx={} peer_ctx={}",
        node.receiver,
        sent_req.n32f_context_id,
        crate::prins::logged_id(&rsp.n32f_context_id)
    );

    Ok(())
}

/// The types that `--peer-encryption` demands of the policy of peer SEPP `fqdn`.
fn demanded_of(fqdn: &str) -> Vec<IeType> {
    sepp_self()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .peer_policy
        .encryption_of(fqdn)
        .to_vec()
}

/// What `--peer-intermediary` says about the way to peer SEPP `fqdn`.
pub(crate) fn intermediaries_of(fqdn: &str) -> Option<Arc<Intermediaries>> {
    sepp_self()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .peer_policy
        .intermediaries_of(fqdn)
}

/// The `ipxProviderSecInfoList` of this SEPP: the nodes on its side.
pub(crate) fn nodes_of(own: Option<&Intermediaries>) -> Option<Vec<IpxProviderSecInfo>> {
    own.map(|own| own.nodes.clone())
        .filter(|nodes| !nodes.is_empty())
}

/// The keys of the intermediaries on the side of `peer`, which sent `list`.
fn keys_for_context(
    peer: &str,
    list: Option<&[IpxProviderSecInfo]>,
    own: Option<&Intermediaries>,
) -> Result<VerifyingKeys, ExchangeParamsError> {
    let keys = verifying_keys_of(peer, list).map_err(ExchangeParamsError::BadSecurityInfo)?;
    Ok(match own {
        Some(own) => own.keys_of_peer(peer, keys),
        None => keys,
    })
}

/// Get this SEPP's sender FQDN from the global context
fn local_identity() -> Result<(String, ()), String> {
    let ctx = sepp_self();
    let context = ctx
        .read()
        .map_err(|_| "context lock poisoned".to_string())?;
    let sender = context
        .sender
        .clone()
        .ok_or("local sender FQDN not configured")?;
    Ok((sender, ()))
}

/// The ES256 keys in the `ipxProviderSecInfoList` of `peer`, by `ipxProviderId`:
/// raw public keys (RFC 7468 SubjectPublicKeyInfo PEM) and those of X.509
/// certificates (TS 29.573 §6.1.5.2.18). The list is optional, and so are both
/// members; one that cannot be read is an error, and so are more than 8
/// keys of one intermediary.
pub(crate) fn verifying_keys_of(
    peer: &str,
    list: Option<&[IpxProviderSecInfo]>,
) -> Result<VerifyingKeys, String> {
    let mut found = VerifyingKeys::new();
    let mut add = |id: &str, key| match add_key(&mut found, id, key) {
        true => Ok(()),
        false => {
            let id = crate::prins::logged_fqdn(id);
            Err(format!(
                "peer [{peer}] RI [{id}] has more than {MAX_KEYS} keys"
            ))
        }
    };
    for info in list.unwrap_or_default() {
        let id = &info.ipx_provider_id;
        for pem in info.raw_public_key_list.iter().flatten() {
            let key = crate::jose::parse_es256_public_key_pem(pem).map_err(|e| {
                let id = crate::prins::logged_fqdn(id);
                format!("peer [{peer}] RI [{id}] sent bad ES256 raw public key: {e}")
            })?;
            add(id, key)?;
        }
        for cert in info.certificate_list.iter().flatten() {
            let key = crate::jose::parse_es256_public_key_from_cert(cert).map_err(|e| {
                let id = crate::prins::logged_fqdn(id);
                format!("peer [{peer}] RI [{id}] sent bad X.509 signing certificate: {e}")
            })?;
            add(id, key)?;
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::StoreRefusal;
    use crate::protection_policy::local_protection_policy;

    #[test]
    fn test_handle_security_capability_request_tls() {
        let mut node = SeppNode::new(1, "sepp.peer.example.com");

        let req_data = SecNegotiateReqData {
            sender: "sepp.peer.example.com".to_string(),
            supported_sec_capability_list: vec![SecurityCapability::Tls],
            target_apiroot_supported: true,
            plmn_id_list: vec![PlmnId::new(310, 260, 3)],
            target_plmn_id: None,
            supported_features: Some("1".to_string()),
        };

        let result = handle_security_capability_request(&mut node, &req_data);
        assert!(result.is_ok());
        assert_eq!(node.negotiated_security_scheme, SecurityCapability::Tls);
        assert!(node.target_apiroot_supported);
        assert_eq!(node.plmn_ids.len(), 1);
    }

    #[test]
    fn test_handle_security_capability_request_none() {
        let mut node = SeppNode::new(1, "sepp.peer.example.com");

        let req_data = SecNegotiateReqData {
            sender: "sepp.peer.example.com".to_string(),
            supported_sec_capability_list: vec![SecurityCapability::None],
            target_apiroot_supported: false,
            plmn_id_list: vec![],
            target_plmn_id: None,
            supported_features: None,
        };

        let result = handle_security_capability_request(&mut node, &req_data);
        assert!(result.is_ok());
        assert_eq!(node.negotiated_security_scheme, SecurityCapability::None);
    }

    #[test]
    fn test_handle_security_capability_request_sender_mismatch() {
        let mut node = SeppNode::new(1, "sepp.peer.example.com");

        let req_data = SecNegotiateReqData {
            sender: "wrong.sender.com".to_string(),
            supported_sec_capability_list: vec![SecurityCapability::Tls],
            ..Default::default()
        };

        let result = handle_security_capability_request(&mut node, &req_data);
        assert!(result.is_err());
    }

    #[test]
    fn test_handle_security_capability_response() {
        let mut node = SeppNode::new(1, "sepp.peer.example.com");

        let rsp_data = SecNegotiateRspData {
            sender: "sepp.peer.example.com".to_string(),
            selected_sec_capability: SecurityCapability::Tls,
            target_apiroot_supported: true,
            plmn_id_list: vec![PlmnId::new(310, 260, 3)],
            supported_features: Some("1".to_string()),
        };

        let offered = [SecurityCapability::Tls];
        let result = handle_security_capability_response(&mut node, &offered, &rsp_data);
        assert!(result.is_ok());
        assert_eq!(node.negotiated_security_scheme, SecurityCapability::Tls);
    }

    /// NONE answers a request that offered NONE, the end of the security, and no
    /// other one.
    #[test]
    fn none_is_selected_only_when_it_was_offered() {
        let _g = crate::context::lock_global_test_state();
        sepp_self()
            .write()
            .unwrap()
            .set_sender("sepp.local.example.com");
        let answer = SecNegotiateRspData {
            sender: "sepp.peer.example.com".to_string(),
            selected_sec_capability: SecurityCapability::None,
            ..Default::default()
        };
        for ending in [true, false] {
            let mut node = SeppNode::new(1, "sepp.peer.example.com");
            node.negotiated_security_scheme = SecurityCapability::Tls;
            let request = crate::n32c_build::build_security_capability_request(&mut node, ending);
            let offered = request.unwrap().supported_sec_capability_list;
            let result = handle_security_capability_response(&mut node, &offered, &answer);
            assert_eq!(result.is_ok(), ending, "{result:?}");
            let wanted = match ending {
                true => SecurityCapability::None,
                false => SecurityCapability::Tls,
            };
            assert_eq!(node.negotiated_security_scheme, wanted);
        }
    }

    #[test]
    fn test_tls_preferred_over_none() {
        // Peer offers both NONE and TLS: TLS must win (TS 29.573 priority)
        let mut node = SeppNode::new(1, "sepp.peer.example.com");
        let req_data = SecNegotiateReqData {
            sender: "sepp.peer.example.com".to_string(),
            supported_sec_capability_list: vec![SecurityCapability::None, SecurityCapability::Tls],
            ..Default::default()
        };
        handle_security_capability_request(&mut node, &req_data).unwrap();
        assert_eq!(node.negotiated_security_scheme, SecurityCapability::Tls);
    }

    #[test]
    fn test_capability_mismatch_is_negotiation_failure() {
        // Peer offers only PRINS but local config (default) has prins=false
        let mut node = SeppNode::new(1, "sepp.peer.example.com");
        let req_data = SecNegotiateReqData {
            sender: "sepp.peer.example.com".to_string(),
            supported_sec_capability_list: vec![SecurityCapability::Prins],
            ..Default::default()
        };
        // Force known local capabilities
        {
            let ctx = sepp_self();
            let mut context = ctx.write().unwrap();
            context.security_capability.tls = true;
            context.security_capability.prins = false;
        }
        let result = handle_security_capability_request(&mut node, &req_data);
        assert!(result.is_err());
    }

    #[test]
    fn test_select_cipher_suite() {
        let peer = vec!["A128GCM".to_string(), "A256GCM".to_string()];
        assert_eq!(
            select_cipher_suite(&peer, SUPPORTED_JWE_SUITES),
            Some("A256GCM".to_string())
        );
        assert_eq!(
            select_cipher_suite(&["A128CBC-HS256".to_string()], SUPPORTED_JWE_SUITES),
            None
        );
    }

    /// Helper: a freshly minted ES256 public key PEM (a peer's signing key).
    fn test_es256_pubkey_pem() -> String {
        use p256::ecdsa::SigningKey;
        use p256::elliptic_curve::rand_core::OsRng;
        use p256::pkcs8::{EncodePublicKey, LineEnding};
        let sk = SigningKey::random(&mut OsRng);
        sk.verifying_key()
            .to_public_key_pem(LineEnding::LF)
            .unwrap()
    }

    /// Lowercase-hex of a byte slice (KAT documentation helper).
    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// KAT (TS 33.501 §13.2.4.4.1 N32-KDF): a fixed 64-octet master `[0x5a;64]`
    /// and a fixed N32-f context ID derive four 32-byte session keys + four
    /// 8-byte IV salts. Each output is checked against an INDEPENDENT in-test
    /// HKDF-Expand-SHA256 reference computed from the documented `info` bytes
    /// (`"N32" || n32_context_id || label`), so the test is self-verifying.
    #[test]
    fn test_n32_kdf_known_answer_vector() {
        use hkdf::Hkdf;
        use sha2::Sha256;

        let master = [0x5au8; 64];
        let n32_context_id = "kat-ctx-0001";
        let km = derive_n32f_key_material(&master, n32_context_id);

        // Independent reference: HKDF-Expand-only over the same PRK + info.
        let expand = |label: &str, len: usize| -> Vec<u8> {
            let hk = Hkdf::<Sha256>::from_prk(&master).unwrap();
            let info = [
                b"N32".as_slice(),
                n32_context_id.as_bytes(),
                label.as_bytes(),
            ]
            .concat();
            let mut out = vec![0u8; len];
            hk.expand(&info, &mut out).unwrap();
            out
        };

        assert_eq!(
            km.parallel_req.0.as_slice(),
            expand("parallel_request_key", 32)
        );
        assert_eq!(
            km.parallel_req.1.as_slice(),
            expand("parallel_request_iv_salt", 8)
        );
        assert_eq!(
            km.parallel_resp.0.as_slice(),
            expand("parallel_response_key", 32)
        );
        assert_eq!(
            km.parallel_resp.1.as_slice(),
            expand("parallel_response_iv_salt", 8)
        );
        assert_eq!(
            km.reverse_req.0.as_slice(),
            expand("reverse_request_key", 32)
        );
        assert_eq!(
            km.reverse_req.1.as_slice(),
            expand("reverse_request_iv_salt", 8)
        );
        assert_eq!(
            km.reverse_resp.0.as_slice(),
            expand("reverse_response_key", 32)
        );
        assert_eq!(
            km.reverse_resp.1.as_slice(),
            expand("reverse_response_iv_salt", 8)
        );

        // Pinned expected hex for `master=[0x5a;64]`, `n32_context_id="kat-ctx-0001"`
        // (documents the vector; matches the independent HKDF reference above).
        assert_eq!(hex(&km.parallel_req.0), KAT_PARALLEL_REQUEST_KEY);
        assert_eq!(hex(&km.parallel_req.1), KAT_PARALLEL_REQUEST_IV_SALT);
        assert_eq!(hex(&km.parallel_resp.0), KAT_PARALLEL_RESPONSE_KEY);
        assert_eq!(hex(&km.parallel_resp.1), KAT_PARALLEL_RESPONSE_IV_SALT);
        assert_eq!(hex(&km.reverse_req.0), KAT_REVERSE_REQUEST_KEY);
        assert_eq!(hex(&km.reverse_req.1), KAT_REVERSE_REQUEST_IV_SALT);
        assert_eq!(hex(&km.reverse_resp.0), KAT_REVERSE_RESPONSE_KEY);
        assert_eq!(hex(&km.reverse_resp.1), KAT_REVERSE_RESPONSE_IV_SALT);

        // The four session keys are pairwise distinct.
        let keys = [
            km.parallel_req.0,
            km.parallel_resp.0,
            km.reverse_req.0,
            km.reverse_resp.0,
        ];
        for i in 0..keys.len() {
            for j in (i + 1)..keys.len() {
                assert_ne!(keys[i], keys[j], "keys {i} and {j} must differ");
            }
        }
        // Each IV salt is exactly 8 bytes, and the four are pairwise distinct.
        let salts = [
            km.parallel_req.1,
            km.parallel_resp.1,
            km.reverse_req.1,
            km.reverse_resp.1,
        ];
        for s in &salts {
            assert_eq!(s.len(), 8);
        }
        for i in 0..salts.len() {
            for j in (i + 1)..salts.len() {
                assert_ne!(salts[i], salts[j], "salts {i} and {j} must differ");
            }
        }
    }

    // Pinned KAT vector for master=[0x5a;64], n32_context_id="kat-ctx-0001".
    const KAT_PARALLEL_REQUEST_KEY: &str =
        "5b6170e2eddda87d53846435e2e123dd0af477ee78fd4d32e0a5de0eacdbf91b";
    const KAT_PARALLEL_REQUEST_IV_SALT: &str = "e075ef5cf1e183bf";
    const KAT_PARALLEL_RESPONSE_KEY: &str =
        "9f7d358bec9041fcc2daa467e84d937c67fe36b1054c30336475c3b43a1b330f";
    const KAT_PARALLEL_RESPONSE_IV_SALT: &str = "48ae73f00fec4cff";
    const KAT_REVERSE_REQUEST_KEY: &str =
        "de260e5e520a2ef2f1fc6361d47841922b5ebd667ea41b6b86432ea8bf10c1be";
    const KAT_REVERSE_REQUEST_IV_SALT: &str = "1c2d3023d4d39ade";
    const KAT_REVERSE_RESPONSE_KEY: &str =
        "bcd5cf7906d4ad3f83e42cc299c73505b8890b9bb3c9e3dfb25286db8b84fdc0";
    const KAT_REVERSE_RESPONSE_IV_SALT: &str = "fe1d7b847195935d";

    /// Determinism + sensitivity of the N32-KDF: identical inputs yield
    /// identical material; a different master or a different N32-f context ID
    /// yields different material (TS 33.501 §13.2.4.4.1).
    #[test]
    fn test_key_material_determinism_and_sensitivity() {
        let master_a = [0x11u8; 64];
        let master_b = [0x22u8; 64];

        let k1 = derive_n32f_key_material(&master_a, "ctx-i-ctx-r");
        let k2 = derive_n32f_key_material(&master_a, "ctx-i-ctx-r");
        assert_eq!(k1, k2, "same master + context => identical material");

        // Different context ID (info) -> different material
        let k3 = derive_n32f_key_material(&master_a, "ctx-X-ctx-r");
        assert_ne!(k1, k3);

        // Different master (PRK) -> different material
        let k4 = derive_n32f_key_material(&master_b, "ctx-i-ctx-r");
        assert_ne!(k1, k4);
    }

    /// The no-TLS fallback exporter secret is exactly 64 octets (a valid HKDF
    /// PRK) and is mirrored across the context-ID pair so both peers agree.
    #[test]
    fn test_resolve_exporter_secret_fallback_is_64_octets() {
        // No secret deposited for this peer, fallback allowed => fallback path.
        let s1 = resolve_exporter_secret(None, "no-tls-peer.example.com", "ctx-i", "ctx-r", true)
            .unwrap();
        let s2 = resolve_exporter_secret(None, "no-tls-peer.example.com", "ctx-r", "ctx-i", true)
            .unwrap();
        assert_eq!(s1.len(), 64);
        assert_eq!(s1, s2, "fallback is order-independent across the ctx pair");
    }

    /// sepp-10: with the no-TLS fallback DISABLED (production strict) and no
    /// RFC 5705 exporter secret deposited, key resolution fails with
    /// UNAVAILABLE_PRINS_CONTEXT; with it enabled (lab/test) it derives the
    /// deterministic 64-octet fallback.
    #[test]
    fn test_resolve_exporter_secret_strict_requires_tls() {
        let err = resolve_exporter_secret(None, "strict-peer.example.com", "ci", "cr", false)
            .unwrap_err();
        assert!(err.contains("UNAVAILABLE_PRINS_CONTEXT"), "got: {err}");
        let ok =
            resolve_exporter_secret(None, "strict-peer.example.com", "ci", "cr", true).unwrap();
        assert_eq!(ok.len(), 64);
    }

    /// sepp-11: only ES256 is advertised for the JWS, and a peer offering no
    /// ES256 (HS256-only) fails exchange-params (suite mismatch, before key
    /// derivation — no TLS fallback needed).
    #[test]
    fn test_jws_suite_es256_only_rejects_hs256_peer() {
        assert_eq!(SUPPORTED_JWS_SUITES, &["ES256"]);
        {
            let ctx = sepp_self();
            let mut context = ctx.write().unwrap();
            context.set_sender("sepp.local.example.com");
        }
        let mut node_b = SeppNode::new(30, "sepp-hs256.example.com");
        node_b.negotiated_security_scheme = SecurityCapability::Prins;
        let req = SecParamExchReqData {
            sender: Some("sepp-hs256.example.com".to_string()),
            n32f_context_id: "ctx".to_string(),
            jwe_cipher_suite_list: vec!["A256GCM".to_string()],
            jws_cipher_suite_list: vec!["HS256".to_string()], // no ES256
            protection_policy_info: None,
            sec_profiles: None,
            ipx_provider_sec_info_list: None,
        };
        let err = handle_exchange_params_request(&mut node_b, &req, None).unwrap_err();
        assert!(err.to_string().contains("JWS cipher suite"), "got: {err}");
    }

    /// sepp-12: a peer offering only A128GCM negotiates A128GCM; the JWE
    /// session key then uses 16 octets (the leading 16 of the 32-octet N32-KDF
    /// output).
    #[test]
    fn test_jwe_suite_negotiates_a128gcm() {
        let _g = crate::context::lock_global_test_state();
        set_allow_insecure_no_tls(true);
        {
            let ctx = sepp_self();
            let mut context = ctx.write().unwrap();
            context.set_sender("sepp.local.example.com");
        }
        let mut node_b = SeppNode::new(31, "sepp-a128.example.com");
        node_b.negotiated_security_scheme = SecurityCapability::Prins;
        let req = SecParamExchReqData {
            sender: Some("sepp-a128.example.com".to_string()),
            n32f_context_id: "a128ctx".to_string(),
            jwe_cipher_suite_list: vec!["A128GCM".to_string()],
            jws_cipher_suite_list: vec!["ES256".to_string()],
            protection_policy_info: None,
            sec_profiles: None,
            ipx_provider_sec_info_list: None,
        };
        let rsp = handle_exchange_params_request(&mut node_b, &req, None).unwrap();
        assert_eq!(rsp.selected_jwe_cipher_suite.as_deref(), Some("A128GCM"));
        assert_eq!(
            crate::jose::JweEnc::from_name("A128GCM").unwrap().key_len(),
            16
        );
    }

    /// C6: with the SAME TLS exporter secret deposited for both peers (as a
    /// real N32-c TLS connection would yield), both sides derive an identical
    /// N32-f session key (TS 33.501 §13.2.4.4).
    #[test]
    fn test_exchange_params_tls_exporter_key_agreement() {
        let _g = crate::context::lock_global_test_state();
        {
            let ctx = sepp_self();
            let mut context = ctx.write().unwrap();
            context.set_sender("sepp.local.example.com");
        }

        // The same RFC 5705 exporter secret both N32-c endpoints would see.
        let exporter_secret = [0x5au8; N32F_EXPORTER_SECRET_LEN];
        let secret = Some(&exporter_secret[..]);

        // A builds the request, carrying its ES256 signing pubkey.
        let a_ctx_id = crate::prins::generate_n32f_context_id();
        let req = SecParamExchReqData {
            sender: Some("sepp-a.example.com".to_string()),
            n32f_context_id: a_ctx_id.clone(),
            jwe_cipher_suite_list: vec!["A256GCM".to_string()],
            jws_cipher_suite_list: vec!["ES256".to_string()],
            protection_policy_info: None,
            sec_profiles: None,
            ipx_provider_sec_info_list: Some(vec![IpxProviderSecInfo {
                ipx_provider_id: "sepp-a.example.com".to_string(),
                raw_public_key_list: Some(vec![test_es256_pubkey_pem()]),
                certificate_list: None,
            }]),
        };

        // B (responder) handles it
        let mut node_b = SeppNode::new(10, "sepp-a.example.com");
        node_b.negotiated_security_scheme = SecurityCapability::Prins;
        let rsp = handle_exchange_params_request(&mut node_b, &req, secret).unwrap();
        assert_eq!(rsp.selected_jwe_cipher_suite.as_deref(), Some("A256GCM"));
        assert_eq!(rsp.selected_jws_cipher_suite.as_deref(), Some("ES256"));
        // The responder has no intermediary to list.
        assert!(rsp.ipx_provider_sec_info_list.is_none());

        // A (initiator) handles the response
        let mut node_a = SeppNode::new(11, "sepp.local.example.com");
        node_a.negotiated_security_scheme = SecurityCapability::Prins;
        handle_exchange_params_response(&mut node_a, &req, &rsp, secret).unwrap();

        let sec_a = node_a.n32f_security.unwrap();
        let sec_b = node_b.n32f_security.unwrap();
        // Identical key hierarchy derived from the shared TLS master secret;
        // mirrored context IDs and mirrored roles (initiator vs responder).
        assert_eq!(sec_a.key_material, sec_b.key_material);
        assert_eq!(sec_a.role, N32fRole::Initiator);
        assert_eq!(sec_b.role, N32fRole::Responder);
        assert_eq!(sec_a.local_context_id, sec_b.peer_context_id);
        assert_eq!(sec_a.peer_context_id, sec_b.local_context_id);
        // Both kids equal the canonical `{initiator}-{responder}` context ID.
        assert_eq!(sec_a.kid, sec_b.kid);
        assert_eq!(
            sec_a.kid,
            format!("{}-{}", a_ctx_id, sec_b.local_context_id)
        );
    }

    /// A second exchange-params replaces the N32-f context when it is stored, as
    /// responder and as initiator, and one that is not stored changes nothing. The
    /// replaced context keeps its SEQ counters while it is there. The responder
    /// sends with it until the initiator has used the new one or refuses the old.
    #[test]
    fn a_replaced_n32f_context_keeps_its_seq_counters() {
        let _g = crate::context::lock_global_test_state();
        {
            let ctx = sepp_self();
            let mut context = ctx.write().unwrap();
            context.set_sender("sepp.local.example.com");
        }
        let request = |ctx_id: &str| SecParamExchReqData {
            sender: Some("sepp-a.example.com".to_string()),
            n32f_context_id: ctx_id.to_string(),
            jwe_cipher_suite_list: vec!["A256GCM".to_string()],
            jws_cipher_suite_list: vec!["ES256".to_string()],
            protection_policy_info: None,
            sec_profiles: None,
            ipx_provider_sec_info_list: Some(vec![IpxProviderSecInfo {
                ipx_provider_id: "sepp-a.example.com".to_string(),
                raw_public_key_list: Some(vec![test_es256_pubkey_pem()]),
                certificate_list: None,
            }]),
        };
        let secret = Some(&[0x5au8; N32F_EXPORTER_SECRET_LEN][..]);
        // Each statement has its own guard: what they call reads the context too.
        let ctx = sepp_self();
        let context = || ctx.read().unwrap();
        for by_peer in [true, false] {
            let peer = format!("sepp-2096-{by_peer}.example.com");
            let mut node = context().node_find_or_add(&peer, None).unwrap();
            node.negotiated_security_scheme = SecurityCapability::Prins;
            let mut exchange = |id: &str| {
                let mut req = request(id);
                req.sender = None;
                if by_peer {
                    handle_exchange_params_request(&mut node, &req, secret).unwrap();
                } else {
                    let mut responder = SeppNode::new(21, "sepp-a.example.com");
                    responder.negotiated_security_scheme = SecurityCapability::Prins;
                    let mut rsp =
                        handle_exchange_params_request(&mut responder, &req, secret).unwrap();
                    rsp.sender = None;
                    handle_exchange_params_response(&mut node, &req, &rsp, secret).unwrap();
                }
                node.clone()
            };
            let kept = || {
                let node = context().node_find_by_receiver(&peer).unwrap();
                node.n32f_security.unwrap().kid
            };

            // The first context, after its first message.
            let first = exchange("first");
            context().node_store_context(&first, by_peer).unwrap();
            let old = kept();
            let sent = |kid: &str| {
                let ctx = crate::sbi_path::build_prins_context(first.id).unwrap();
                assert_eq!(ctx.kid, kid);
                ctx.next_send_seq(N32fDirection::Request).unwrap()
            };
            assert_eq!(sent(&old), 0);

            let second = exchange("second");
            if by_peer {
                context().node_begin_exchange(second.id).unwrap();
                assert_eq!(
                    context().node_store_context(&second, true),
                    Err(StoreRefusal::OwnExchange)
                );
                context().node_end_exchange(second.id);
            }
            assert_eq!(kept(), old, "not stored yet");
            assert_eq!(sent(&old), 1);

            context().node_store_context(&second, by_peer).unwrap();
            let new = kept();
            assert_ne!(new, old);
            let node = || context().node_find(first.id).unwrap();
            let previous = node().n32f_previous.unwrap();
            assert_eq!(previous.security.kid, old);
            if by_peer {
                assert_eq!(sent(&old), 2);
                // The peer has used the old one once more, then the new one.
                context().node_confirm_context(first.id, &old);
                assert_eq!(sent(&old), 3);
                context().node_confirm_context(first.id, &new);
            }
            assert_eq!(sent(&new), 0);

            // The peer refuses the context in use, and makes another one.
            context().node_refuse_context(first.id, &old);
            assert!(!node().needs_handshake());
            context().node_refuse_context(first.id, &new);
            assert!(node().needs_handshake());
            let third = exchange("third");
            context().node_store_context(&third, by_peer).unwrap();
            assert!(!node().needs_handshake());
            assert_eq!(sent(&kept()), 0);
            context().node_remove(second.id);
        }
    }

    /// Every exchange makes other keys, also with the exporter secret of the same
    /// connection and when the peer uses its context ID again: the IDs of both
    /// SEPPs are part of the derivation (TS 33.501 §13.2.4.4.1), and this SEPP
    /// takes a random one each time. So no key is used with a counter that starts
    /// again, also not after a restart.
    #[test]
    fn exchanges_on_one_connection_have_different_keys() {
        let _g = crate::context::lock_global_test_state();
        sepp_self()
            .write()
            .unwrap()
            .set_sender("sepp.local.example.com");
        let secret = Some(&[0x5au8; N32F_EXPORTER_SECRET_LEN][..]);
        let request = |id: &str| SecParamExchReqData {
            sender: None,
            n32f_context_id: id.to_string(),
            jwe_cipher_suite_list: vec!["A256GCM".to_string()],
            jws_cipher_suite_list: vec!["ES256".to_string()],
            protection_policy_info: None,
            sec_profiles: None,
            ipx_provider_sec_info_list: None,
        };
        let node = || {
            let mut node = SeppNode::new(0, "sepp-a.example.com");
            node.negotiated_security_scheme = SecurityCapability::Prins;
            node
        };
        let mut all = Vec::new();
        // As responder, to a peer that repeats its ID.
        for _ in 0..2 {
            let mut node = node();
            handle_exchange_params_request(&mut node, &request("0123456789ABCDEF"), secret)
                .unwrap();
            all.push(node.n32f_security.unwrap().key_material.clone());
        }
        // As initiator, to a peer that repeats its ID.
        for _ in 0..2 {
            let mut node = node();
            let req = request(&crate::prins::generate_n32f_context_id());
            let rsp = SecParamExchRspData {
                sender: None,
                n32f_context_id: "FEDCBA9876543210".to_string(),
                selected_jwe_cipher_suite: Some("A256GCM".to_string()),
                selected_jws_cipher_suite: Some("ES256".to_string()),
                sel_protection_policy_info: None,
                sel_sec_profiles: None,
                ipx_provider_sec_info_list: None,
            };
            handle_exchange_params_response(&mut node, &req, &rsp, secret).unwrap();
            all.push(node.n32f_security.unwrap().key_material.clone());
        }
        let mut keys: Vec<[u8; 32]> = all
            .iter()
            .flat_map(|m| {
                [
                    m.parallel_req.0,
                    m.parallel_resp.0,
                    m.reverse_req.0,
                    m.reverse_resp.0,
                ]
            })
            .collect();
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(keys.len(), 16);
        assert_eq!(format!("{:?}", all[0]), "N32fKeyMaterial(redacted)");
    }

    /// #100: an `exchange-params` request that OMITS `sender` is accepted end to end
    /// by the handler — `sender` is optional (`required: [n32fContextId]` only), and
    /// this used to be refused with `MANDATORY_IE_INCORRECT` → 400 twice over: once
    /// by serde on the bare `String`, once by an explicit empty-string check.
    ///
    /// Without the exporter secret of the connection, and with the no-TLS fallback
    /// disabled, the exchange fails.
    #[test]
    fn exchange_params_accepts_an_omitted_sender_and_uses_the_association_fqdn() {
        let _g = crate::context::lock_global_test_state();
        {
            let ctx = sepp_self();
            let mut context = ctx.write().unwrap();
            context.set_sender("sepp.local.example.com");
        }
        let base = SecParamExchReqData {
            sender: None,
            n32f_context_id: "00cd00cd00cd00cd".to_string(),
            jwe_cipher_suite_list: vec!["A256GCM".to_string()],
            jws_cipher_suite_list: vec!["ES256".to_string()],
            protection_policy_info: None,
            sec_profiles: None,
            ipx_provider_sec_info_list: None,
        };

        set_allow_insecure_no_tls(false);
        let secret = [0x5a; N32F_EXPORTER_SECRET_LEN];
        let mut node_absent = SeppNode::new(21, "sepp-nosender.example.com");
        node_absent.negotiated_security_scheme = SecurityCapability::Prins;
        let rsp = handle_exchange_params_request(&mut node_absent, &base, Some(&secret))
            .expect("an omitted sender must be accepted and resolve to the association FQDN");
        assert_eq!(rsp.selected_jws_cipher_suite.as_deref(), Some("ES256"));

        let mut node_wrong = SeppNode::new(24, "sepp-nosender.example.com");
        node_wrong.negotiated_security_scheme = SecurityCapability::Prins;
        let err = handle_exchange_params_request(&mut node_wrong, &base, None).unwrap_err();
        assert!(
            err.to_string().contains("UNAVAILABLE_PRINS_CONTEXT"),
            "got {err}"
        );

        // An explicit sender equal to the association FQDN behaves identically.
        set_allow_insecure_no_tls(true);
        let mut node_explicit = SeppNode::new(22, "sepp-nosender.example.com");
        node_explicit.negotiated_security_scheme = SecurityCapability::Prins;
        let explicit = SecParamExchReqData {
            sender: Some("sepp-nosender.example.com".to_string()),
            ..base.clone()
        };
        handle_exchange_params_request(&mut node_explicit, &explicit, None)
            .expect("an explicit sender is still accepted");

        // A sender naming a THIRD party on this association is still a mismatch: it
        // is either misrouted or an impersonation attempt.
        let mut node_other = SeppNode::new(23, "sepp-nosender.example.com");
        node_other.negotiated_security_scheme = SecurityCapability::Prins;
        let impostor = SecParamExchReqData {
            sender: Some("sepp-elsewhere.example.com".to_string()),
            ..base.clone()
        };
        let err = handle_exchange_params_request(&mut node_other, &impostor, None).unwrap_err();
        assert!(err.to_string().contains("FQDN mismatch"), "got {err}");
    }

    #[test]
    fn test_exchange_params_accepts_missing_ipx_sec_info() {
        let _g = crate::context::lock_global_test_state();
        // ipxProviderSecInfoList is OPTIONAL (only n32fContextId is mandatory in
        // SecParamExchReqData, TS 29.573 §6.1.5.2.4); its absence must NOT reject
        // the handshake.
        set_allow_insecure_no_tls(true);
        {
            let ctx = sepp_self();
            let mut context = ctx.write().unwrap();
            context.set_sender("sepp.local.example.com");
        }
        let mut node_b = SeppNode::new(13, "sepp-noipx.example.com");
        node_b.negotiated_security_scheme = SecurityCapability::Prins;
        let req = SecParamExchReqData {
            sender: Some("sepp-noipx.example.com".to_string()),
            n32f_context_id: "00ab00ab00ab00ab".to_string(),
            jwe_cipher_suite_list: vec!["A256GCM".to_string()],
            jws_cipher_suite_list: vec!["ES256".to_string()],
            protection_policy_info: None,
            sec_profiles: None,
            ipx_provider_sec_info_list: None,
        };
        let rsp = handle_exchange_params_request(&mut node_b, &req, None).unwrap();
        assert_eq!(rsp.selected_jws_cipher_suite.as_deref(), Some("ES256"));
    }

    #[test]
    fn raw_public_keys_are_read() {
        let list = vec![IpxProviderSecInfo {
            ipx_provider_id: "ri-unit.example.com".to_string(),
            raw_public_key_list: Some(vec![test_es256_pubkey_pem()]),
            certificate_list: None,
        }];
        let keys = verifying_keys_of("sepp-peer.example.com", Some(&list)).unwrap();
        assert!(keys.contains_key("ri-unit.example.com"));
        // Missing list accepted (optional IE).
        assert!(verifying_keys_of("sepp-peer.example.com", None)
            .unwrap()
            .is_empty());
        // Malformed raw public key fails the handshake.
        let bad = vec![IpxProviderSecInfo {
            ipx_provider_id: "ri-bad.example.com".to_string(),
            raw_public_key_list: Some(vec!["not-a-pem".to_string()]),
            certificate_list: None,
        }];
        assert!(verifying_keys_of("p", Some(&bad)).is_err());
    }

    /// #2945: all keys that the peer lists for an intermediary are kept, up to a limit.
    #[test]
    fn an_intermediary_can_list_eight_keys() {
        use p256::pkcs8::EncodePublicKey;
        let listed = |count: u8| {
            let pem = |seed: u8| {
                let key = p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap();
                let key = *key.verifying_key();
                key.to_public_key_pem(Default::default()).unwrap()
            };
            let mut keys: Vec<String> = (1..=count).map(pem).collect();
            keys.push(pem(1));
            let list = [IpxProviderSecInfo {
                ipx_provider_id: "RI.example.com".to_string(),
                raw_public_key_list: Some(keys),
                certificate_list: None,
            }];
            verifying_keys_of("peer", Some(&list)).map(|keys| keys["ri.example.com"].len())
        };
        assert_eq!(listed(8), Ok(8));
        assert!(listed(9).is_err());
    }

    /// #2945: two peers that list an intermediary with the same name have a key each,
    /// for the messages of their own context, and it goes away with that context.
    #[test]
    fn the_keys_of_a_peer_belong_to_its_context() {
        let _g = crate::context::lock_global_test_state();
        crate::sepp_context_init(16, 16);
        let ctx = sepp_self();
        ctx.write().unwrap().set_sender("sepp.local.example.com");
        let context = || ctx.read().unwrap();
        let ids = [(0x41u8, "sepp-2945-a"), (0x42, "sepp-2945-b")].map(|(seed, peer)| {
            use p256::pkcs8::EncodePublicKey;
            let key = p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap();
            let key = *key.verifying_key();
            let pem = key.to_public_key_pem(Default::default()).unwrap();
            let peer = format!("{peer}.example.com");
            let mut node = context().node_find_or_add(&peer, None).unwrap();
            node.negotiated_security_scheme = SecurityCapability::Prins;
            let req = SecParamExchReqData {
                sender: Some(peer),
                n32f_context_id: format!("{seed:016x}"),
                jwe_cipher_suite_list: vec!["A256GCM".to_string()],
                jws_cipher_suite_list: vec!["ES256".to_string()],
                protection_policy_info: Some(local_protection_policy()),
                sec_profiles: None,
                ipx_provider_sec_info_list: Some(vec![IpxProviderSecInfo {
                    ipx_provider_id: "ri.example.com".to_string(),
                    raw_public_key_list: Some(vec![pem]),
                    certificate_list: None,
                }]),
            };
            let secret = [seed; N32F_EXPORTER_SECRET_LEN];
            handle_exchange_params_request(&mut node, &req, Some(&secret)).unwrap();
            context().node_store_context(&node, true).unwrap();
            (node.id, node.n32f_security.unwrap().local_context_id, key)
        });
        for (id, _, key) in &ids {
            let used = crate::sbi_path::build_prins_context(*id).unwrap();
            let expected = VerifyingKeys::from([("ri.example.com".to_string(), vec![*key])]);
            assert_eq!(used.peer_verifying_keys, expected);
        }
        let (id, context_id, _) = &ids[0];
        context().node_delete_context(*id, context_id);
        let gone = context().node_find(*id).unwrap();
        assert!(gone.n32f_security.is_none() && gone.n32f_previous.is_none());
        assert!(crate::sbi_path::build_prins_context(ids[1].0).is_some());
    }

    /// Strict-peer (I3): a peer/RI that advertises its ES256 signing key via an
    /// X.509 `certificateList` (instead of a raw public key) gets that key
    /// extracted and registered, and a modificationsBlock JWS it signs then
    /// verifies against the registered key — i.e. our SEPP (verifier) accepts a
    /// cert-profile SEPP's (signer's) signature. Fail-closed on a bad cert.
    #[test]
    fn the_key_of_a_certificate_is_read() {
        use p256::ecdsa::SigningKey;
        // Signer's real ES256 identity, advertised as an X.509 certificate.
        let sk = SigningKey::from_slice(&[0x33u8; 32]).unwrap();
        let vk = *sk.verifying_key();
        let cert_pem = crate::jose::build_test_x509_cert_pem(&vk);
        let list = vec![IpxProviderSecInfo {
            ipx_provider_id: "ri-cert.example.com".to_string(),
            raw_public_key_list: None,
            certificate_list: Some(vec![cert_pem]),
        }];
        // The extracted key IS the signer's real key.
        let registered = verifying_keys_of("sepp-peer.example.com", Some(&list)).unwrap();
        let got = registered
            .get("ri-cert.example.com")
            .expect("certificate signing key registered");
        assert_eq!(got[..], [vk]);

        // Strict-peer proof: signer signs, our SEPP verifies with the cert key.
        let jws = crate::jose::jws_sign_es256(
            &sk,
            b"modificationsBlock-entry",
            Some("ri-cert.example.com"),
        )
        .unwrap();
        assert_eq!(
            crate::jose::jws_verify_es256(&got[0], &jws).unwrap(),
            b"modificationsBlock-entry"
        );

        // Fail-closed: a malformed certificate fails the handshake.
        let bad = vec![IpxProviderSecInfo {
            ipx_provider_id: "ri-badcert.example.com".to_string(),
            raw_public_key_list: None,
            certificate_list: Some(vec![
                "-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n".to_string(),
            ]),
        }];
        assert!(verifying_keys_of("p", Some(&bad)).is_err());
    }

    #[test]
    fn test_exchange_params_suite_mismatch_rejected() {
        {
            let ctx = sepp_self();
            let mut context = ctx.write().unwrap();
            context.set_sender("sepp.local.example.com");
        }
        let mut node_b = SeppNode::new(12, "sepp-a.example.com");
        node_b.negotiated_security_scheme = SecurityCapability::Prins;
        let req = SecParamExchReqData {
            sender: Some("sepp-a.example.com".to_string()),
            n32f_context_id: "ctx".to_string(),
            jwe_cipher_suite_list: vec!["A128CBC-HS256".to_string()],
            jws_cipher_suite_list: vec!["ES256".to_string()],
            protection_policy_info: None,
            sec_profiles: None,
            ipx_provider_sec_info_list: None,
        };
        assert!(handle_exchange_params_request(&mut node_b, &req, None).is_err());
    }

    // ------------------------------------------------------------------
    // sepp-05: exchange-params protection-policy negotiation
    // ------------------------------------------------------------------

    /// The exchange-params responder returns the selected policy. Uses a unique
    /// peer FQDN + the deterministic no-TLS fallback so it never touches the shared TLS-exporter store of the other handshake tests.
    #[test]
    fn test_exchange_params_responder_returns_the_selected_policy() {
        let _g = crate::context::lock_global_test_state();
        // No TLS exporter is deposited for this peer; enable the lab fallback.
        set_allow_insecure_no_tls(true);
        {
            let ctx = sepp_self();
            let mut context = ctx.write().unwrap();
            context.set_sender("sepp.local.example.com");
        }

        let mut peer_policy = local_protection_policy();
        if let Some(types) = peer_policy.data_type_enc_policy.as_mut() {
            types.retain(|t| *t != IeType::Other);
        }
        let offered = peer_policy.data_type_enc_policy.clone();

        let req = SecParamExchReqData {
            sender: Some("sepp-neg-peer.example.com".to_string()),
            n32f_context_id: "00aa11bb22cc33dd".to_string(),
            jwe_cipher_suite_list: vec!["A256GCM".to_string()],
            jws_cipher_suite_list: vec!["ES256".to_string()],
            protection_policy_info: Some(peer_policy),
            sec_profiles: Some(vec!["profA".to_string()]),
            ipx_provider_sec_info_list: None,
        };

        let mut node_b = SeppNode::new(20, "sepp-neg-peer.example.com");
        node_b.negotiated_security_scheme = SecurityCapability::Prins;
        let rsp = handle_exchange_params_request(&mut node_b, &req, None).unwrap();

        // The response carries the selected policy with the intersected types
        // and echoes the selected security profiles.
        let sel = rsp.sel_protection_policy_info.as_ref().unwrap();
        assert_eq!(sel.data_type_enc_policy, offered);
        assert_eq!(
            rsp.sel_sec_profiles.as_deref(),
            Some(&["profA".to_string()][..])
        );
    }

    /// #2958: a modification policy that is not the agreed one gives one warning for each
    /// negotiation, whichever SEPP started it, and nothing else. TS 33.501 §13.2.3.6.
    #[test]
    fn another_modification_policy_is_a_warning_2958() {
        const PEER: &str = "sepp-2958.example.com";
        assert!(nextgcore_core::test_log::init());
        let _g = crate::context::lock_global_test_state();
        set_allow_insecure_no_tls(true);
        let list = |name: &str| -> Vec<ApiIeMapping> {
            serde_json::from_value(serde_json::json!([{
                "apiSignature": "{apiRoot}/vendor/v1/x",
                "apiMethod": "GET",
                "IeList": [{ "ieLoc": "HEADER", "ieType": "NONSENSITIVE", "reqIe": name,
                    "isModifiable": true }],
            }]))
            .unwrap()
        };
        let policy = |name: &str| {
            let mut policy = local_protection_policy();
            policy.api_ie_mapping_list.extend(list(name));
            Some(policy)
        };
        let configure = |agreed: bool| {
            let ctx = sepp_self();
            let mut context = ctx.write().unwrap();
            context.set_sender("sepp.local.example.com");
            let plmn = crate::peer_policy::plmn_from_digits("x", "001", "01").unwrap();
            let own = crate::context::SecurityCapabilityConfig {
                tls: true,
                prins: true,
            };
            let mut settings = Vec::new();
            if agreed {
                let text = serde_json::json!({ "peerModifiable": list("X-Agreed") });
                settings.push((PEER.to_string(), text.to_string()));
            }
            context.peer_policy = crate::peer_policy::PeerPolicy::new(&[(PEER.into(), plmn)], &[])
                .and_then(|policy| policy.with_intermediaries(&settings, &own))
                .unwrap();
        };
        let request = |name: &str| SecParamExchReqData {
            sender: Some(PEER.to_string()),
            n32f_context_id: "00aa11bb22cc33dd".to_string(),
            jwe_cipher_suite_list: vec!["A256GCM".to_string()],
            jws_cipher_suite_list: vec!["ES256".to_string()],
            protection_policy_info: policy(name),
            sec_profiles: None,
            ipx_provider_sec_info_list: None,
        };
        for (agreed, name, wanted) in [
            (true, "x-agreed", 0),
            (true, "X-Other", 1),
            (false, "X-Other", 0),
        ] {
            configure(agreed);
            let warnings = |what: &str, negotiation: &mut dyn FnMut()| {
                let log = nextgcore_core::test_log::watch(PEER);
                negotiation();
                let mut lines = log.records();
                lines.retain(|line| line.contains("modification policy"));
                assert_eq!(lines.len(), wanted, "{what}, {agreed} {name}: {lines:?}");
                for line in lines {
                    assert!(line.starts_with("WARN"), "{line}");
                    assert!(line.ends_with(
                        "only configured: GET {apiRoot}/vendor/v1/x request header x-agreed; \
                         only in its policy: GET {apiRoot}/vendor/v1/x request header x-other"
                    ));
                }
            };
            let mut node = SeppNode::new(22, PEER);
            node.negotiated_security_scheme = SecurityCapability::Prins;
            let mut answer = None;
            warnings("a request", &mut || {
                let made = handle_exchange_params_request(&mut node, &request(name), None);
                answer = Some(made.unwrap());
            });
            let mut update = request(name);
            update.jwe_cipher_suite_list.clear();
            update.jws_cipher_suite_list.clear();
            warnings("an update", &mut || {
                handle_parameter_update(&node, &update).unwrap();
            });
            // An update of the keys alone has no policy.
            update.protection_policy_info = None;
            update.ipx_provider_sec_info_list = Some(Vec::new());
            let log = nextgcore_core::test_log::watch(PEER);
            handle_parameter_update(&node, &update).unwrap();
            assert!(log.records().is_empty(), "{:?}", log.records());

            let mut answer = answer.unwrap();
            answer.sender = Some(PEER.to_string());
            answer.sel_protection_policy_info = policy(name);
            warnings("an answer", &mut || {
                let sent = request(name);
                handle_exchange_params_response(&mut node, &sent, &answer, None).unwrap();
            });
        }
        sepp_self().write().unwrap().peer_policy = Default::default();
    }

    /// The selected policy has the entries of both SEPPs. If the answer would be over
    /// the largest message, the request is refused and nothing of it is kept.
    #[test]
    fn a_policy_that_makes_the_answer_too_large_is_refused() {
        let _g = crate::context::lock_global_test_state();
        set_allow_insecure_no_tls(true);
        {
            let ctx = sepp_self();
            let mut context = ctx.write().unwrap();
            context.set_sender("sepp.local.example.com");
        }
        let own = local_protection_policy();
        let own_size = serde_json::to_vec(&own).unwrap().len();
        // The entries of another vendor, whose own size is below the limit.
        let request = |size: usize| {
            let mut policy = own.clone();
            policy.api_ie_mapping_list.clear();
            let mut left = size;
            while left > 0 {
                let mut api = own.api_ie_mapping_list[0].clone();
                let n = policy.api_ie_mapping_list.len();
                api.api_signature = ApiSignature::Uri(format!("{{apiRoot}}/vendor/v1/{n}"));
                left = left.saturating_sub(serde_json::to_vec(&api).unwrap().len());
                policy.api_ie_mapping_list.push(api);
            }
            SecParamExchReqData {
                sender: Some("sepp-large.example.com".to_string()),
                n32f_context_id: "00aa11bb22cc33de".to_string(),
                jwe_cipher_suite_list: vec!["A256GCM".to_string()],
                jws_cipher_suite_list: vec!["ES256".to_string()],
                protection_policy_info: Some(policy),
                sec_profiles: None,
                ipx_provider_sec_info_list: None,
            }
        };
        let limit = DEFAULT_MAX_REQUEST_BODY_SIZE;
        for (size, taken) in [
            (limit - own_size - 20_000, true),
            (limit - own_size + 20_000, false),
        ] {
            let request = request(size);
            assert!(serde_json::to_vec(&request).unwrap().len() < limit);
            let mut node = SeppNode::new(21, "sepp-large.example.com");
            node.negotiated_security_scheme = SecurityCapability::Prins;
            let result = handle_exchange_params_request(&mut node, &request, None);
            assert_eq!(node.n32f_security.is_some(), taken, "{size}");
            match result {
                Ok(answer) => {
                    assert!(taken, "{size}");
                    assert!(serde_json::to_vec(&answer).unwrap().len() <= limit);
                }
                Err(error) => {
                    assert!(!taken, "{size}: {error}");
                    let wanted = (409, "REQUESTED_PARAM_MISMATCH");
                    assert_eq!(error.status_and_cause(), wanted);
                }
            }
        }
    }

    /// The SecParamExchReqData serializes with the spec field names
    /// (protectionPolicyInfo / ipxProviderSecInfoList / apiIeMappingList /
    /// dataTypeEncPolicy / IeList) and no bespoke modificationPolicyAllowedPaths.
    #[test]
    fn test_sec_param_exch_req_serialization_is_spec_shaped() {
        let req = SecParamExchReqData {
            sender: Some("sepp-a.example.com".to_string()),
            n32f_context_id: "0011223344556677".to_string(),
            jwe_cipher_suite_list: vec!["A256GCM".to_string()],
            jws_cipher_suite_list: vec!["ES256".to_string()],
            protection_policy_info: Some(local_protection_policy()),
            sec_profiles: Some(vec!["profA".to_string()]),
            ipx_provider_sec_info_list: Some(vec![IpxProviderSecInfo {
                ipx_provider_id: "ipx1.example.com".to_string(),
                raw_public_key_list: Some(vec!["rawkey".to_string()]),
                certificate_list: None,
            }]),
        };
        let v = serde_json::to_value(&req).unwrap();
        let s = serde_json::to_string(&req).unwrap();
        assert!(v.get("protectionPolicyInfo").is_some());
        assert!(v.get("ipxProviderSecInfoList").is_some());
        assert!(s.contains("apiIeMappingList"));
        assert!(s.contains("dataTypeEncPolicy"));
        assert!(s.contains("\"IeList\""));
        assert!(s.contains("UEID"));
        assert!(s.contains("AUTHENTICATION_MATERIAL"));
        assert!(!s.contains("modificationPolicyAllowedPaths"));
        // The bespoke modificationsSigningPublicKey IE must be gone (TS 29.573).
        assert!(!s.contains("modificationsSigningPublicKey"));
    }
}
