//! PRINS - PRotection of attributes at the Inter-PLMN N32 interface
//!
//! Implements N32-f message protection per TS 29.573 sec 6.3 and
//! TS 33.501 sec 13.2:
//!
//! - `DataToIntegrityProtectBlock` (metaData / requestLine / headers /
//!   payload with `encBlockIndex` references) travels as the JWE AAD
//! - `DataToIntegrityProtectAndCipherBlock` (`dataToEncrypt` array) is the
//!   JWE plaintext (alg="dir", enc="A256GCM")
//! - `modificationsBlock` is there only if an intermediary changed something
//!   (TS 29.573 Table 6.2.5.2.2-1): one flattened JWS for each, whose payload has
//!   the JWE tag. This SEPP sends none, and checks those that it gets
//! - decode/verify failures map onto `N32fErrorType` for the
//!   `/n32c-handshake/v1/n32f-error` report (TS 29.573 sec 6.1.5.4)
//!
//! Session keys are per-peer, established during the N32-c
//! exchange-params handshake (see `n32c_handler::derive_n32f_key_material`).

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use nextgcore_sbi::message::SbiPart;
use nextgcore_sbi::multipart;
use nextgcore_sbi::server::DEFAULT_MAX_REQUEST_BODY_SIZE;
use nextgcore_sbi::types::SbiServiceType;
use p256::ecdsa::VerifyingKey;

use crate::context::{normalized_sepp_fqdn, PlmnId};
use crate::intermediary::{
    self, is_node_of, may_change, ApiCall, ChangeError, Intermediaries, MAX_OPERATIONS,
};
use crate::jose::{self, b64url_decode, b64url_encode, FlatJwe, FlatJws, JoseError, JweEnc};
use crate::n32c_handler::{ApiIeMapping, N32fDirection, N32fKeyMaterial, N32fRole};
use crate::request_uri;

/// ES256 public keys by the identity that signs with them, which is the JWS `kid`.
/// An intermediary can have several, for example while it changes its key.
pub type VerifyingKeys = HashMap<String, Vec<VerifyingKey>>;

/// How many keys an intermediary can have.
pub(crate) const MAX_KEYS: usize = 8;

/// Add a key of `identity`, an FQDN. `false` if it has [`MAX_KEYS`] others.
pub(crate) fn add_key(keys: &mut VerifyingKeys, identity: &str, key: VerifyingKey) -> bool {
    let of_node = keys.entry(normalized_sepp_fqdn(identity)).or_default();
    if of_node.contains(&key) {
        return true;
    }
    let room = of_node.len() < MAX_KEYS;
    if room {
        of_node.push(key);
    }
    room
}

// ============================================================================
// N32-f SEQ counters + anti-replay windows (TS 33.501 §13.2.4.4.1)
//
// Nonce = IV salt(8) || SEQ(32-bit). SEQ starts at 0 and increments per
// encryption, with a separate counter per IV salt (i.e. per (N32-f context,
// originator role, direction)). The receiver reads SEQ back from the JWE nonce
// and runs a sliding-window anti-replay check.
// ============================================================================

/// A new exchange of keys is due when half of the SEQ values are used.
const RENEW_AT: u32 = 1 << 31;

/// The SEQ counters and replay windows of one N32-f context, by direction. They
/// belong to its keys: every user of the context shares this one, for as long as
/// it has the keys, so that no SEQ is used twice with a key.
#[derive(Default)]
pub struct SeqState {
    /// The next SEQ to send, which is also how many were used.
    next: [AtomicU32; 2],
    received: [Mutex<ReplayWindow>; 2],
}

impl std::fmt::Debug for SeqState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeqState")
            .field("next", &self.next)
            .finish()
    }
}

impl SeqState {
    /// The SEQ of the next message that this SEPP sends in `direction`. At the
    /// limit there is none: the counter stays there and does not start again.
    fn next(&self, direction: N32fDirection) -> Result<u32, JoseError> {
        self.next[direction as usize]
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |seq| seq.checked_add(1))
            .map_err(|_| JoseError::Crypto("the N32-f context sends no more messages".into()))
    }

    /// Nothing more is sent with this context, by no user of it.
    pub fn close(&self) {
        for next in &self.next {
            next.store(u32::MAX, Ordering::SeqCst);
        }
    }

    /// Whether so many SEQ values are used, by this SEPP or by the peer, that the
    /// context must be replaced. The peer's count too: it may have no address of
    /// this SEPP, and cannot start the exchange then.
    pub fn renewal_due(&self) -> bool {
        let sent = |next: &AtomicU32| next.load(Ordering::SeqCst) >= RENEW_AT;
        let received = |window: &Mutex<ReplayWindow>| {
            let window = window.lock().unwrap_or_else(|e| e.into_inner());
            window.high.is_some_and(|seq| seq >= RENEW_AT)
        };
        self.next.iter().any(sent) || self.received.iter().any(received)
    }

    /// A state in which `next` is the next SEQ in both directions (tests).
    #[cfg(test)]
    pub(crate) fn starting_at(next: u32) -> Self {
        Self {
            next: [AtomicU32::new(next), AtomicU32::new(next)],
            received: Default::default(),
        }
    }
}

/// 64-entry sliding anti-replay window (IPsec/RFC 6479 style). `high` is the
/// largest accepted SEQ; bit `high - seq` of `bitmap` marks an accepted SEQ
/// within the window.
#[derive(Default)]
struct ReplayWindow {
    high: Option<u32>,
    bitmap: u64,
}

impl ReplayWindow {
    const WIDTH: u32 = 64;

    /// Accept `seq` if it is new and within the window, committing it; reject a
    /// duplicate or a SEQ older than the window.
    fn check_and_commit(&mut self, seq: u32) -> Result<(), String> {
        match self.high {
            None => {
                self.high = Some(seq);
                self.bitmap = 1; // bit 0 = the high water mark itself
                Ok(())
            }
            Some(high) if seq > high => {
                let shift = seq - high;
                self.bitmap = if shift >= Self::WIDTH {
                    1
                } else {
                    (self.bitmap << shift) | 1
                };
                self.high = Some(seq);
                Ok(())
            }
            Some(high) => {
                let diff = high - seq;
                if diff >= Self::WIDTH {
                    return Err(format!(
                        "N32-f SEQ {seq} is older than the replay window (high {high})"
                    ));
                }
                let bit = 1u64 << diff;
                if self.bitmap & bit != 0 {
                    return Err(format!("N32-f SEQ {seq} replayed"));
                }
                self.bitmap |= bit;
                Ok(())
            }
        }
    }
}

/// PRINS security context for an established N32-f connection.
///
/// The symmetric `session_key` is used **only** for the JWE
/// (confidentiality + integrity of the protected payload). The
/// modificationsBlock entries are verified with *asymmetric* keys (TS 33.501
/// §13.2.4.6): each intermediary signs its own with its private key, and it is
/// verified with the public key that the peer listed for it.
#[derive(Clone)]
pub struct PrinsContext {
    /// N32-f context ID allocated by the local SEPP (peer puts this into
    /// the metaData of messages it sends to us)
    pub local_context_id: String,
    /// N32-f context ID allocated by the peer SEPP (we put this into the
    /// metaData of messages we send to the peer)
    pub peer_context_id: String,
    /// The full N32-f key hierarchy (TS 33.501 §13.2.4.4.1): four A256GCM
    /// session keys + four IV salts, selected by role + direction. Reserved
    /// for the JWE only (never the modificationsBlock JWS).
    pub key_material: N32fKeyMaterial,
    /// This SEPP's N32-c role; selects which key set we use to PROTECT the
    /// messages we originate (the peer's role is its `opposite`).
    pub role: N32fRole,
    /// Key identifier (kid) for the session key
    pub kid: String,
    /// The SEQ counters and replay windows that belong to `key_material`.
    pub seq: Arc<SeqState>,
    /// This SEPP's FQDN
    pub local_fqdn: String,
    /// The ES256 public keys that the peer listed for this context, keyed by
    /// identity FQDN (== the JWS `kid` / modificationsBlock identity).
    /// A modificationsBlock entry is rejected unless the signer's public
    /// key is registered here.
    pub peer_verifying_keys: VerifyingKeys,
    /// What the intermediaries on the side of the peer may change, from its policy.
    pub peer_modifiable: Arc<Vec<ApiIeMapping>>,
    /// The intermediary on the side of this SEPP, with its keys and what it may change,
    /// from the configuration.
    pub own_side: Option<Arc<Intermediaries>>,
    /// Negotiated JWE content-encryption profile (sepp-12): A128GCM or A256GCM.
    /// The session-key length follows it (16 vs 32 octets of `key_material`).
    pub jwe_enc: JweEnc,
    /// This SEPP's serving PLMN-IDs, stamped into the metaData of messages it
    /// originates (sepp-09). Empty => no PLMN stamped (backward compatible).
    pub local_plmn_ids: Vec<PlmnId>,
    /// PLMN-IDs bound to this N32-f context (the peer's serving PLMNs learned
    /// at handshake). On receive, the message's claimed sender PLMN-ID must be
    /// one of these (sepp-09). Empty => the consistency check is skipped.
    pub peer_plmn_ids: Vec<PlmnId>,
}

impl std::fmt::Debug for PrinsContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrinsContext")
            .field("local_context_id", &self.local_context_id)
            .field("peer_context_id", &self.peer_context_id)
            .field("kid", &self.kid)
            .field("local_fqdn", &self.local_fqdn)
            .field(
                "registered_verifying_keys",
                &self.peer_verifying_keys.keys().collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl PrinsContext {
    pub fn new(
        local_context_id: impl Into<String>,
        peer_context_id: impl Into<String>,
        key_material: N32fKeyMaterial,
        role: N32fRole,
        kid: impl Into<String>,
        local_fqdn: impl Into<String>,
    ) -> Self {
        Self {
            local_context_id: local_context_id.into(),
            peer_context_id: peer_context_id.into(),
            key_material,
            role,
            kid: kid.into(),
            seq: Arc::default(),
            local_fqdn: local_fqdn.into(),
            peer_verifying_keys: HashMap::new(),
            peer_modifiable: Arc::default(),
            own_side: None,
            jwe_enc: JweEnc::A256Gcm,
            local_plmn_ids: Vec::new(),
            peer_plmn_ids: Vec::new(),
        }
    }

    /// The `authorizedIpxId` of the messages that this SEPP sends.
    fn authorized_ipx_id(&self) -> String {
        self.own_side
            .as_ref()
            .and_then(|own| own.operator.clone())
            .unwrap_or_else(default_authorized_ipx_id)
    }

    /// The (session key, IV salt) this SEPP uses to PROTECT a message it
    /// originates in `direction` (selected by its own role).
    pub fn protect_key(&self, direction: N32fDirection) -> (&[u8; 32], &[u8; 8]) {
        self.key_material.select(self.role, direction)
    }

    /// The (session key, IV salt) this SEPP uses to UNPROTECT a message the
    /// peer originated in `direction` (selected by the peer's role).
    pub fn unprotect_key(&self, direction: N32fDirection) -> (&[u8; 32], &[u8; 8]) {
        self.key_material.select(self.role.opposite(), direction)
    }

    /// Allocate the next SEQ for a message this SEPP ORIGINATES in `direction`
    /// (sepp-02). SEQ starts at 0 and increments per encryption, with a
    /// separate counter per (N32-f context, originator role, direction) — i.e.
    /// per IV salt. An error when all of them are used ([`SeqState`]).
    pub fn next_send_seq(&self, direction: N32fDirection) -> Result<u32, JoseError> {
        self.seq.next(direction)
    }

    /// Anti-replay check + commit for a received message the PEER originated in
    /// `direction` (sepp-02). Rejects a SEQ already seen or older than the
    /// sliding window. Must be called only AFTER the JWE AEAD authenticates the
    /// message, so a tampered message never advances the window.
    pub fn check_recv_seq(&self, direction: N32fDirection, seq: u32) -> Result<(), String> {
        let mut w = self.seq.received[direction as usize]
            .lock()
            .map_err(|_| "N32-f replay window poisoned".to_string())?;
        w.check_and_commit(seq)
    }

    /// Register a peer/IPX ES256 public key under its identity FQDN. The
    /// modificationsBlock JWS for that identity is verified against it.
    pub fn register_verifying_key(&mut self, identity: impl Into<String>, key: VerifyingKey) {
        add_key(&mut self.peer_verifying_keys, &identity.into(), key);
    }
}

// ============================================================================
// TS 29.573 sec 6.3 reformatted-message structures
// ============================================================================

/// Location of an IE within the reformatted HTTP message (TS 29.573
/// §6.1.5.3.6 / OpenAPI `IeLocation`). Shared by `RequestLine` (sepp-03) and
/// `HttpPayload` (sepp-04).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IeLocation {
    UriParam,
    Header,
    Body,
    MultipartBinary,
    UriPath,
}

/// PLMN-ID as carried in the reformatted message metaData (TS 29.573 `PlmnId`:
/// 3-digit `mcc`, 2-3-digit `mnc`). Used for the sepp-09 consistency check.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlmnIdMeta {
    pub mcc: String,
    pub mnc: String,
}

impl PlmnIdMeta {
    /// Encode an internal `PlmnId` into the wire form (zero-padded mcc/mnc).
    fn from_plmn(p: &PlmnId) -> Self {
        let mnc = if p.mnc_len == 2 {
            format!("{:02}", p.mnc)
        } else {
            format!("{:03}", p.mnc)
        };
        Self {
            mcc: format!("{:03}", p.mcc),
            mnc,
        }
    }

    /// Whether this claimed PLMN-ID is one of `plmns` (numeric mcc/mnc compare).
    fn matches_any(&self, plmns: &[PlmnId]) -> bool {
        match (self.mcc.parse::<u16>(), self.mnc.parse::<u16>()) {
            (Ok(mcc), Ok(mnc)) => plmns.iter().any(|p| p.mcc == mcc && p.mnc == mnc),
            _ => false,
        }
    }
}

/// The literal stored in `authorizedIpxId` when no first-hop RI is authorized
/// (TS 29.573 §6.2.5.2.9: the field is mandatory; sepp-07).
const AUTHORIZED_IPX_ID_NONE: &str = "NULL";

/// metaData of the DataToIntegrityProtectBlock (TS 29.573 table 6.3.2-1)
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct N32fMetaData {
    /// N32-f context ID allocated by the *receiving* SEPP
    pub n32f_context_id: String,
    /// Unique message ID (for n32f-error correlation)
    pub message_id: String,
    /// Identity of the first-hop IPX (TS 29.573 §6.2.5.2.9: mandatory, always
    /// serialized; "NULL" when no RI is authorized — sepp-07).
    #[serde(default = "default_authorized_ipx_id")]
    pub authorized_ipx_id: String,
    /// Sender (home/visited) PLMN-ID, for the receiving SEPP's PLMN-ID
    /// consistency check (sepp-09). Omitted when the originator serves no PLMN.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_plmn_id: Option<PlmnIdMeta>,
}

fn default_authorized_ipx_id() -> String {
    AUTHORIZED_IPX_ID_NONE.to_string()
}

/// Request line of the original SBI request (TS 29.573 §6.2.5.2.6 `RequestLine`).
/// The SBI URL is split into scheme / authority / path / queryFragment on
/// protect and re-joined on unprotect; `protocolVersion` is fixed at "2".
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestLine {
    pub method: String,
    pub scheme: String,
    pub authority: String,
    /// Request path, excluding any query/fragment.
    pub path: String,
    /// HTTP version token; always "2" for N32-f (HTTP/2).
    pub protocol_version: String,
    /// Query (and/or fragment) part of the URL, without the leading '?'.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query_fragment: Option<String>,
    /// Which IeLocations of the path/query are protected (TS 29.573).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_query_protect_ind: Option<Vec<IeLocation>>,
}

/// Encoded HTTP header value (TS 29.573 §6.2.5.2.7 `EncodedHttpHeaderValue`):
/// either the cleartext value (string) or a reference `{ "encBlockIndex": i }`
/// to an encrypted leaf in the `dataToEncrypt` array.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum EncodedHttpHeaderValue {
    /// Cleartext header value
    Plain(String),
    /// Reference into the cipher block's `dataToEncrypt`
    Encrypted {
        #[serde(rename = "encBlockIndex")]
        enc_block_index: usize,
    },
}

/// HTTP header carried in the integrity-protected block (TS 29.573 §6.2.5.2.7
/// `HttpHeader`): the field key is `header` and the value is an
/// `EncodedHttpHeaderValue` (sepp-06).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct HttpHeader {
    pub header: String,
    pub value: EncodedHttpHeaderValue,
}

/// One HttpPayload element (TS 29.573 §6.2.5.2.8): a single leaf of the body
/// addressed by an RFC 6901 JSON Pointer `iePath`. A cleartext leaf carries
/// its JSON value; an encrypted leaf carries `{"encBlockIndex": i}` referencing
/// the `dataToEncrypt` array. A binary part of a `multipart/related` body is two
/// `MULTIPART_BINARY` elements, `<pointer>/contenttype` and `<pointer>/data`,
/// after the `<pointer>/contentId` that refers to it. Another body that is not
/// JSON is a single `MULTIPART_BINARY` element with an empty `iePath`, whose
/// value is the base64url-encoded bytes. TS 29.573 does not define that one.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct N32fPayloadElement {
    pub ie_path: String,
    pub ie_value_location: IeLocation,
    pub value: serde_json::Value,
}

/// DataToIntegrityProtectBlock (TS 29.573 §6.2.5.2.5): integrity-protected
/// (JWE AAD) but cleartext. Carries `requestLine` for a forwarded API request
/// and `statusLine` for a forwarded API response — the two are mutually
/// exclusive (exactly one present).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DataToIntegrityProtectBlock {
    pub meta_data: N32fMetaData,
    /// Request line of the forwarded HTTP API request (present for a request).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_line: Option<RequestLine>,
    /// Status line of the forwarded HTTP API response — a string, e.g. "200"
    /// (present for a response; TS 29.573 §6.2.5.2.5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_line: Option<String>,
    #[serde(default)]
    pub headers: Vec<HttpHeader>,
    #[serde(default)]
    pub payload: Vec<N32fPayloadElement>,
}

/// DataToIntegrityProtectAndCipherBlock: the JWE plaintext
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DataToIntegrityProtectAndCipherBlock {
    pub data_to_encrypt: Vec<serde_json::Value>,
}

/// Payload of a modificationsBlock JWS entry (TS 29.573 sec 6.3.4)
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModificationsBlockPayload {
    /// FQDN of the entity that created this entry
    pub identity: String,
    /// JSON Patch operations (RFC 6902) on the clear part of the message. Without a
    /// change it is absent, or null (TS 33.501 §13.2.4.5.2).
    #[serde(default, deserialize_with = "null_is_empty")]
    pub operations: Vec<serde_json::Value>,
    /// The JWE Authentication Tag of the sending SEPP's JWE (TS 33.501
    /// §13.2.4.5.1 / TS 29.573 §6.2.5.2.10): EVERY modificationsBlock entry
    /// binds to this same tag for replay protection — entries are NOT chained
    /// to the previous JWS signature (RI ordering is the array order). sepp-08.
    pub tag: String,
}

fn null_is_empty<'de, D>(input: D) -> Result<Vec<serde_json::Value>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let list: Option<Vec<serde_json::Value>> = serde::Deserialize::deserialize(input)?;
    Ok(list.unwrap_or_default())
}

/// The protected N32-f message (N32fReformattedReqMsg shape)
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct N32fReformattedMessage {
    /// FlatJweJson: AAD = DataToIntegrityProtectBlock,
    /// plaintext = DataToIntegrityProtectAndCipherBlock
    pub reformatted_data: FlatJwe,
    /// One FlatJwsJson for each intermediary that changed something; else absent
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub modifications_block: Vec<FlatJws>,
}

// ============================================================================
// n32f-error reporting (TS 29.573 sec 6.1.5.4, N32fErrorInfo)
// ============================================================================

/// N32-f error types (TS 29.573 Table 6.1.5.3.7-1).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum N32fErrorType {
    IntegrityCheckFailed,
    IntegrityCheckOnModificationsFailed,
    ModificationsInstructionsFailed,
    DecipheringFailed,
    MessageReconstructionFailed,
    /// "shall not be used by N32-f error reporting procedure over the N32-c
    /// interface": this SEPP answers it on N32-f.
    ContextNotFound,
    IntegrityKeyExpired,
    EncryptionKeyExpired,
    PolicyMismatch,
    // The ones that a roaming intermediary sends (NOTE 2 of the table).
    NetworkMaintenance,
    InsufficientResources,
    NoConnectionDueToContract,
    #[serde(rename = "IDLE_N32F_CONNECTION")]
    IdleN32fConnection,
    SwitchingToAnotherRi,
    NoConnectionDueToConnectivity,
    /// A value that the table does not have.
    #[serde(untagged)]
    Other(String),
}

/// Why an attribute of a message is not reconstructed (TS 29.573 Table
/// 6.1.5.3.8-1).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FailureReason {
    InvalidJsonPointer,
    InvalidIndexToEncryptedBlock,
    InvalidHttpHeader,
    /// A value that the table does not have.
    #[serde(untagged)]
    Other(String),
}

/// An [`N32fErrorType`] or a [`FailureReason`] in a log line: as in the message, if
/// it has the form of an enumeration value.
pub(crate) fn logged_value(value: &impl serde::Serialize) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(text)) if is_enumeration_value(&text) => text,
        _ => "of another form".to_string(),
    }
}

/// Whether `text` has the form of an enumeration value or a cause (TS 29.501
/// §5.2.2): upper case, digits and `_`.
pub(crate) fn is_enumeration_value(text: &str) -> bool {
    text.len() <= 64
        && text.starts_with(|c: char| c.is_ascii_uppercase())
        && text
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

/// N32fErrorInfo body POSTed to {apiRoot}/n32c-handshake/v1/n32f-error
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct N32fErrorInfo {
    /// messageId of the failed N32-f message
    pub n32f_message_id: String,
    /// What failed
    pub n32f_error_type: N32fErrorType,
    /// Per-IPX modification failures (TS 29.573 §6.1.5.4).
    ///
    /// Issue #99: was `Vec<String>`. A conformant peer SEPP deserialises this as
    /// an array of `FailedModificationInfo` OBJECTS, so a list of bare strings
    /// could not be parsed at all -- and this report is emitted exactly when the
    /// N32 link is already failing, so the malformed shape destroyed
    /// diagnosability at the worst moment.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failed_modification_list: Vec<FailedModificationInfo>,
    /// Reconstruction diagnostics (TS 29.573 §6.1.5.4). Was `Vec<String>`; see
    /// above.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub error_details_list: Vec<N32fErrorDetail>,
    /// The N32-f context the failure relates to. Issue #99: absent before, so a
    /// peer holding several contexts could not tell which one failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub n32f_context_id: Option<String>,
}

/// One IPX's modification failure (TS 29.573 §6.1.5.4 `FailedModificationInfo`,
/// `TS29573_N32_Handshake.yaml:503-533`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FailedModificationInfo {
    /// Identity of the IPX whose modification could not be applied.
    pub ipx_id: String,
    /// Why it failed.
    pub n32f_error_type: N32fErrorType,
}

/// An attribute that was not reconstructed (TS 29.573 Table 6.1.5.2.13-1). Both
/// members are mandatory and this SEPP sends both; an older one sends only the
/// second.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct N32fErrorDetail {
    /// The name of a header, or an `iePath` of the message. It can have an
    /// identifier in it, so it is for the peer that has the message, not for the log.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribute: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub msg_reconstruct_fail_reason: Option<FailureReason>,
}

/// Error raised while unprotecting an N32-f message; carries everything
/// needed to produce the spec-shaped n32f-error report.
#[derive(Debug, Clone)]
pub struct N32fUnprotectError {
    pub error_type: N32fErrorType,
    pub message_id: Option<String>,
    pub detail: String,
    pub failed_modifications: Vec<String>,
    /// The attribute that was not reconstructed, and why, for the report.
    pub not_reconstructed: Box<N32fErrorDetail>,
}

impl N32fUnprotectError {
    pub(crate) fn new(
        error_type: N32fErrorType,
        message_id: Option<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            error_type,
            message_id,
            detail: detail.into(),
            failed_modifications: Vec::new(),
            not_reconstructed: Box::default(),
        }
    }

    fn because(mut self, reason: FailureReason) -> Self {
        self.not_reconstructed.msg_reconstruct_fail_reason = Some(reason);
        self
    }

    fn in_attribute(mut self, attribute: &str) -> Self {
        self.not_reconstructed.attribute = Some(attribute.to_string());
        self
    }

    /// Convert into the on-the-wire `N32fErrorInfo`.
    ///
    /// `n32f_context_id` is passed in rather than stored on the error: the error
    /// is raised deep in unprotection, which does not know the context, while the
    /// caller emitting the report always does (issue #99, criterion 4).
    pub fn to_error_info(&self, n32f_context_id: Option<&str>) -> N32fErrorInfo {
        // Only these two are for a modification (Table 6.1.5.2.12-1).
        let of_modification = match self.error_type {
            N32fErrorType::IntegrityCheckOnModificationsFailed => self.error_type.clone(),
            _ => N32fErrorType::ModificationsInstructionsFailed,
        };
        let detail = Some(&*self.not_reconstructed).filter(|detail| {
            self.error_type == N32fErrorType::MessageReconstructionFailed
                && detail.attribute.is_some()
                && detail.msg_reconstruct_fail_reason.is_some()
        });
        N32fErrorInfo {
            n32f_message_id: self.message_id.clone().unwrap_or_else(|| "unknown".into()),
            n32f_error_type: self.error_type.clone(),
            failed_modification_list: self
                .failed_modifications
                .iter()
                .map(|ipx_id| FailedModificationInfo {
                    ipx_id: ipx_id.clone(),
                    n32f_error_type: of_modification.clone(),
                })
                .collect(),
            error_details_list: detail.into_iter().cloned().collect(),
            n32f_context_id: n32f_context_id.map(str::to_string),
        }
    }
}

impl std::fmt::Display for N32fUnprotectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}: {}", self.error_type, self.detail)
    }
}

// ============================================================================
// Protect (sending SEPP)
// ============================================================================

/// Apply PRINS protection to an outgoing SBI request, producing the
/// N32fReformattedMessage per TS 29.573 sec 6.3.
///
/// Whatever policy was exchanged, encrypted are every value of the body, as in an
/// answer ([`protect_response_message`]), every value of the query, the UE
/// identities in the path, and the headers that can have a credential or a UE
/// identity (TS 33.501 §5.9.3.3). The names of resources, parameters and
/// attributes are in the clear.
pub fn protect_message(
    ctx: &PrinsContext,
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
) -> Result<N32fReformattedMessage, JoseError> {
    let mut cipher_block = DataToIntegrityProtectAndCipherBlock::default();
    let mut request_line = build_request_line(method, url);
    request_uri::protect(&mut request_line, |value| cipher_block.add(value.into()))
        .map_err(JoseError::UnsupportedUri)?;
    let payload = body_payload(headers, body, &mut cipher_block)?;
    let headers = message_headers(headers, &mut cipher_block);

    let integrity_block = DataToIntegrityProtectBlock {
        meta_data: N32fMetaData {
            // The receiver looks the context up by the ID *it* allocated
            n32f_context_id: ctx.peer_context_id.clone(),
            message_id: generate_message_id(),
            authorized_ipx_id: ctx.authorized_ipx_id(),
            // sepp-09: stamp this SEPP's serving PLMN-ID (if configured) so the
            // receiver can verify PLMN-ID consistency against the N32-f context.
            sender_plmn_id: ctx.local_plmn_ids.first().map(PlmnIdMeta::from_plmn),
        },
        request_line: Some(request_line),
        status_line: None,
        headers,
        payload,
    };

    let msg = seal(ctx, N32fDirection::Request, &integrity_block, &cipher_block)?;

    log::info!(
        "PRINS protect: {} ({} encrypted IEs, n32fContextId={}, msg_id={})",
        logged_method(method),
        cipher_block.data_to_encrypt.len(),
        logged_id(&integrity_block.meta_data.n32f_context_id),
        integrity_block.meta_data.message_id
    );

    Ok(msg)
}

/// Apply PRINS protection to an outgoing SBI *response*, producing the
/// N32fReformattedMessage (N32fReformattedRspMsg shape) per TS 29.573 §6.3.
/// The receiving SEPP calls this after forwarding the reconstructed request to
/// the target NF, to protect that NF's HTTP response for return over N32-f.
/// Every value of the body is encrypted, whatever policy was exchanged: an
/// answer can have authentication vectors, keys and subscriber identifiers in it
/// (TS 33.501 §5.9.3.3). The names of its attributes are in the clear. The headers
/// are as in a request.
///
/// `request_id` is the message ID of the request it answers: a response has the
/// same one (TS 33.501 §13.2.4.3.1.2).
pub fn protect_response_message(
    ctx: &PrinsContext,
    request_id: &str,
    status_code: u16,
    headers: &[(String, String)],
    body: Option<&[u8]>,
) -> Result<N32fReformattedMessage, JoseError> {
    let mut cipher_block = DataToIntegrityProtectAndCipherBlock::default();
    let payload = body_payload(headers, body, &mut cipher_block)?;
    let headers = message_headers(headers, &mut cipher_block);

    let integrity_block = DataToIntegrityProtectBlock {
        meta_data: N32fMetaData {
            n32f_context_id: ctx.peer_context_id.clone(),
            message_id: request_id.to_string(),
            authorized_ipx_id: ctx.authorized_ipx_id(),
            sender_plmn_id: ctx.local_plmn_ids.first().map(PlmnIdMeta::from_plmn),
        },
        request_line: None,
        status_line: Some(status_code.to_string()),
        headers,
        payload,
    };

    let msg = seal(
        ctx,
        N32fDirection::Response,
        &integrity_block,
        &cipher_block,
    )?;

    log::info!(
        "PRINS protect response: status={} ({} payload leaves)",
        status_code,
        integrity_block.payload.len()
    );

    Ok(msg)
}

/// The headers that carry an access token or a client credentials assertion.
/// They are encrypted "irrespective of the Data-type Encryption Policy"
/// (TS 33.501 §5.9.3.3).
const CREDENTIAL_HEADERS: [&str; 3] = [
    "Authorization",
    "3gpp-Sbi-Client-Credentials",
    "3gpp-Sbi-Source-Nf-Client-Credentials",
];

/// The name of the credential header that `name` is.
fn credential_header(name: &str) -> Option<&'static str> {
    CREDENTIAL_HEADERS
        .into_iter()
        .find(|known| known.eq_ignore_ascii_case(name))
}

/// Whether the header `name` can have a UE identity in its value: the URI of a
/// resource, the UE that a message is about (TS 29.500 §5.2.3.3), or a parameter
/// of a delegated discovery.
fn can_name_a_ue(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    ["location", "content-location", "3gpp-sbi-correlation-info"].contains(&name.as_str())
        || name.starts_with("3gpp-sbi-discovery-")
}

/// `headers` as `HttpHeader`s, the values of [`CREDENTIAL_HEADERS`] and of those
/// that [`can_name_a_ue`] encrypted.
fn message_headers(
    headers: &[(String, String)],
    cipher_block: &mut DataToIntegrityProtectAndCipherBlock,
) -> Vec<HttpHeader> {
    headers
        .iter()
        .map(|(name, value)| HttpHeader {
            header: name.clone(),
            value: if credential_header(name).is_some() || can_name_a_ue(name) {
                EncodedHttpHeaderValue::Encrypted {
                    enc_block_index: cipher_block.add(value.clone().into()),
                }
            } else {
                EncodedHttpHeaderValue::Plain(value.clone())
            },
        })
        .collect()
}

/// Whether `key` has a form that TS 29.571 defines for a `Supi` or a `Gpsi`. The
/// last alternative of both patterns, `.+`, is not one of them.
fn is_subscriber_id(key: &str) -> bool {
    let digits = |id: &str| (5..=15).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_digit());
    let Some((kind, id)) = key.split_once('-') else {
        return false;
    };
    match kind {
        "imsi" | "msisdn" => digits(id),
        "nai" | "gci" | "gli" => !id.is_empty(),
        "extid" => id.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty() && !domain.is_empty() && !domain.contains('@')
        }),
        _ => false,
    }
}

impl DataToIntegrityProtectAndCipherBlock {
    /// Encrypt `value`: its `encBlockIndex`.
    fn add(&mut self, value: serde_json::Value) -> usize {
        self.data_to_encrypt.push(value);
        self.data_to_encrypt.len() - 1
    }

    /// Encrypt `value`: the reference that a payload element has instead.
    fn reference(&mut self, value: serde_json::Value) -> serde_json::Value {
        serde_json::json!({ "encBlockIndex": self.add(value) })
    }
}

/// Whether a body of this media type is JSON (RFC 6839 §3.1).
pub(crate) fn is_json(content_type: &str) -> bool {
    let essence = content_type.split(';').next().unwrap_or_default().trim();
    let essence = essence.to_ascii_lowercase();
    essence.ends_with("/json") || essence.ends_with("+json")
}

/// The value of the `Content-Type` header.
pub(crate) fn content_type<'a>(
    headers: impl IntoIterator<Item = (&'a String, &'a String)>,
) -> Option<&'a str> {
    headers
        .into_iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        .map(|(_, value)| value.trim())
}

pub(crate) fn is_multipart(content_type: &str) -> bool {
    content_type
        .get(..10)
        .is_some_and(|t| t.eq_ignore_ascii_case("multipart/"))
}

/// The payload elements of `body`: one per leaf of the JSON body (RFC 6901
/// pointers), each an `{encBlockIndex}` reference into `cipher_block`. The binary parts of a `multipart/related` body follow
/// the leaf that refers to them ([`with_binary_parts`]). A body of another media
/// type is one encrypted element.
fn body_payload(
    headers: &[(String, String)],
    body: Option<&[u8]>,
    cipher_block: &mut DataToIntegrityProtectAndCipherBlock,
) -> Result<Vec<N32fPayloadElement>, JoseError> {
    let Some(body) = body.filter(|body| !body.is_empty()) else {
        return Ok(Vec::new());
    };
    let media_type = content_type(headers.iter().map(|(k, v)| (k, v)));
    let (json, parts) = match media_type {
        Some(t) if multipart::is_multipart_related(t) => {
            let message = multipart::decode(t, body).map_err(|_| {
                JoseError::UnsupportedBody("the multipart/related body is not valid")
            })?;
            let json = message
                .json
                .and_then(|json| serde_json::from_str(&json).ok())
                .ok_or(JoseError::UnsupportedBody(
                    "the multipart/related body has no valid JSON part",
                ))?;
            (json, message.parts)
        }
        Some(t) if is_multipart(t) => {
            return Err(JoseError::UnsupportedBody(
                "a multipart body must be multipart/related",
            ))
        }
        other => match serde_json::from_slice(body) {
            Ok(json) if other.is_none_or(is_json) => (json, Vec::new()),
            Err(_) if other.is_some_and(is_json) => {
                return Err(JoseError::UnsupportedBody("the JSON body is not valid"))
            }
            _ => {
                return Ok(vec![N32fPayloadElement {
                    ie_path: String::new(),
                    ie_value_location: IeLocation::MultipartBinary,
                    value: cipher_block.reference(b64url_encode(body).into()),
                }])
            }
        },
    };
    let mut payload = Vec::new();
    flatten_body_leaves(&json, String::new(), cipher_block, &mut payload);
    with_binary_parts(payload, &parts, cipher_block)
}

/// How much more the encrypted values of one message may have together, each
/// counted every time the message refers to it: the limit of a request body on
/// the SBI.
struct EncryptedValueBudget(usize);

impl EncryptedValueBudget {
    fn new() -> Self {
        Self(DEFAULT_MAX_REQUEST_BODY_SIZE)
    }

    /// Whether `bytes` more are within the limit, which then has them.
    fn take(&mut self, bytes: usize) -> bool {
        match self.0.checked_sub(bytes) {
            Some(left) => {
                self.0 = left;
                true
            }
            None => false,
        }
    }
}

/// The length of `value` as JSON text, which is not built.
fn json_len(value: &serde_json::Value) -> usize {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 += bytes.len();
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    match serde_json::to_writer(&mut count, value) {
        Ok(()) => count.0,
        Err(_) => usize::MAX,
    }
}

/// `payload` with the binary parts of the message (TS 29.573 Table 6.2.5.2.8-1,
/// Annex B.3): after the leaf with a `contentId` (RefToBinaryData of TS 29.571)
/// come the content type of that part in the clear, and its data encrypted.
///
/// A part is named by the attribute that refers to it. One without a reference,
/// a `Content-Id` or a `Content-Type` has no such form, so the message is
/// refused rather than sent without it. So is one where the pointer would show a
/// subscriber identifier of an encrypted value.
///
/// A part is written once per reference. The message is refused when its
/// encrypted values are then beyond [`EncryptedValueBudget`], as the receiving
/// SEPP would refuse it.
fn with_binary_parts(
    payload: Vec<N32fPayloadElement>,
    parts: &[SbiPart],
    cipher_block: &mut DataToIntegrityProtectAndCipherBlock,
) -> Result<Vec<N32fPayloadElement>, JoseError> {
    if parts.is_empty() {
        return Ok(payload);
    }
    let mut by_id = HashMap::new();
    for part in parts {
        let (Some(id), Some(content_type)) = (&part.content_id, &part.content_type) else {
            return Err(JoseError::UnsupportedBody(
                "a binary part has no Content-Id or no Content-Type",
            ));
        };
        if by_id
            .insert(bare_content_id(id), (content_type, &part.data))
            .is_some()
        {
            return Err(JoseError::UnsupportedBody(
                "two binary parts have the same Content-Id",
            ));
        }
    }
    let mut budget = EncryptedValueBudget::new();
    let mut within = cipher_block
        .data_to_encrypt
        .iter()
        .all(|value| budget.take(json_len(value)));
    let mut sent = HashSet::new();
    let mut out = Vec::new();
    for element in payload {
        let mut references = Vec::new();
        let index = enc_block_index(&element.value);
        let value = match index {
            Some(index) => cipher_block.data_to_encrypt.get(index),
            None => Some(&element.value),
        };
        if let Some(value) = value {
            binary_references(value, &element.ie_path, &mut references);
        }
        let shown = |pointer: &str| {
            let below = pointer.strip_prefix(&element.ie_path).unwrap_or(pointer);
            below
                .split('/')
                .any(|t| is_subscriber_id(&rfc6901_unescape(t)))
        };
        if index.is_some() && references.iter().any(|(pointer, _)| shown(pointer)) {
            return Err(JoseError::UnsupportedBody(
                "a binary part is named by a subscriber identifier",
            ));
        }
        out.push(element);
        for (pointer, id) in references {
            let id = bare_content_id(&id);
            let Some((&known, (content_type, data))) = by_id.get_key_value(id) else {
                continue;
            };
            sent.insert(known);
            // The base64 text with its quotes, and the content type.
            let written = data.len().div_ceil(3) * 4 + 2 + content_type.len();
            within = within && budget.take(written);
            if !within {
                return Err(JoseError::UnsupportedBody(
                    "the binary parts are too large for one N32-f message",
                ));
            }
            let data = cipher_block.reference(STANDARD.encode(data).into());
            for (name, value) in [
                ("contenttype", serde_json::json!(content_type)),
                ("data", data),
            ] {
                out.push(N32fPayloadElement {
                    ie_path: format!("{pointer}/{name}"),
                    ie_value_location: IeLocation::MultipartBinary,
                    value,
                });
            }
        }
    }
    if sent.len() != by_id.len() {
        return Err(JoseError::UnsupportedBody(
            "no attribute of the JSON body refers to a binary part",
        ));
    }
    Ok(out)
}

/// A Content-ID without the angle brackets that RFC 2045 §7 puts around it.
fn bare_content_id(id: &str) -> &str {
    let id = id.trim();
    id.strip_prefix('<')
        .and_then(|id| id.strip_suffix('>'))
        .unwrap_or(id)
}

/// The attributes `contentId` at and below `value`, which is at `pointer`: the
/// pointer of the attribute they are in, and their value.
fn binary_references(value: &serde_json::Value, pointer: &str, out: &mut Vec<(String, String)>) {
    match value {
        serde_json::Value::String(id) => {
            if let Some(parent) = pointer.strip_suffix("/contentId") {
                out.push((parent.to_string(), id.clone()));
            }
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                binary_references(v, &format!("{pointer}/{}", rfc6901_escape(k)), out);
            }
        }
        serde_json::Value::Array(items) => {
            for (i, v) in items.iter().enumerate() {
                binary_references(v, &format!("{pointer}/{i}"), out);
            }
        }
        _ => {}
    }
}

/// The index of an `{encBlockIndex}` reference.
fn enc_block_index(value: &serde_json::Value) -> Option<usize> {
    value.get("encBlockIndex")?.as_u64()?.try_into().ok()
}

/// The protected message of the two blocks, as this SEPP sends it in
/// `direction`.
fn seal(
    ctx: &PrinsContext,
    direction: N32fDirection,
    integrity_block: &DataToIntegrityProtectBlock,
    cipher_block: &DataToIntegrityProtectAndCipherBlock,
) -> Result<N32fReformattedMessage, JoseError> {
    let aad_bytes =
        serde_json::to_vec(integrity_block).map_err(|e| JoseError::Format(e.to_string()))?;
    let plaintext =
        serde_json::to_vec(cipher_block).map_err(|e| JoseError::Format(e.to_string()))?;

    // This SEPP's session key and IV salt for the direction, selected by role
    // from the N32-f key hierarchy (TS 33.501 §13.2.4.4.1). sepp-02: the 96-bit
    // GCM nonce is `IV salt (8B) || SEQ (32-bit)`, the SEQ allocated from this
    // SEPP's per-salt counter. sepp-12: the enc (A128/A256GCM) follows the
    // negotiated profile; the session key is its leading `key_len` octets.
    let (key, iv_salt) = ctx.protect_key(direction);
    let seq = ctx.next_send_seq(direction)?;
    let jwe = jose::jwe_encrypt_with_iv_salt(
        key,
        ctx.jwe_enc,
        iv_salt,
        seq,
        &plaintext,
        Some(&aad_bytes),
        Some(&ctx.kid),
    )?;

    Ok(N32fReformattedMessage {
        reformatted_data: jwe,
        modifications_block: Vec::new(),
    })
}

// ============================================================================
// Unprotect (receiving SEPP)
// ============================================================================

/// Reconstructed SBI request after successful unprotection.
#[derive(Debug, Clone)]
pub struct ReconstructedRequest {
    pub method: String,
    pub url: String,
    pub headers: HashMap<String, String>,
    pub body: Option<Vec<u8>>,
    pub message_id: String,
}

/// Reconstructed SBI response after successful unprotection (the sending SEPP
/// recovers this from an N32fReformattedRspMsg to relay to the consumer NF).
#[derive(Debug, Clone)]
pub struct ReconstructedResponse {
    pub status_code: u16,
    pub headers: HashMap<String, String>,
    pub body: Option<Vec<u8>>,
    pub message_id: String,
}

/// Why the URI of a received request is not put together.
enum UriError {
    /// The encrypted value cannot be used.
    Value(N32fUnprotectError),
    Uri(String),
}

impl From<String> for UriError {
    fn from(detail: String) -> Self {
        Self::Uri(detail)
    }
}

/// Core PRINS verify+decrypt+reassemble, shared by the request and response
/// unprotect paths. Returns the authenticated integrity block plus the
/// reconstructed headers/body and the messageId.
///
/// Verification order per TS 29.573: parse AAD (cleartext copy is needed for
/// the error report's messageId), verify the JWS modification chain,
/// AEAD-decrypt (which authenticates the AAD), apply allowed JSON-Patch
/// operations, then reassemble headers/body. `direction` selects the session
/// key and anti-replay counter: `Request` for a received N32-f request,
/// `Response` for a received N32-f response.
#[allow(clippy::type_complexity)]
fn unprotect_common(
    ctx: &PrinsContext,
    msg: &N32fReformattedMessage,
    direction: N32fDirection,
    call: Option<&ApiCall>,
) -> Result<
    (
        DataToIntegrityProtectBlock,
        HashMap<String, String>,
        Option<Vec<u8>>,
        String,
    ),
    N32fUnprotectError,
> {
    // --- Parse the (not yet authenticated) AAD for metaData/messageId ---
    let aad_b64 = msg.reformatted_data.aad.as_ref().ok_or_else(|| {
        N32fUnprotectError::new(
            N32fErrorType::MessageReconstructionFailed,
            None,
            "missing JWE aad (DataToIntegrityProtectBlock)",
        )
    })?;
    let aad_bytes = b64url_decode(aad_b64).map_err(|e| {
        N32fUnprotectError::new(
            N32fErrorType::MessageReconstructionFailed,
            None,
            e.to_string(),
        )
    })?;
    let mut integrity_block: DataToIntegrityProtectBlock = serde_json::from_slice(&aad_bytes)
        .map_err(|e| {
            N32fUnprotectError::new(
                N32fErrorType::MessageReconstructionFailed,
                None,
                format!("bad DataToIntegrityProtectBlock: {}", jose::json_error(&e)),
            )
        })?;
    let message_id = integrity_block.meta_data.message_id.clone();

    // The peer must address us by the context ID we allocated
    if integrity_block.meta_data.n32f_context_id != ctx.local_context_id {
        return Err(N32fUnprotectError::new(
            N32fErrorType::ContextNotFound,
            Some(message_id),
            "unknown n32fContextId",
        ));
    }

    // --- Verify the entries of the intermediaries, if there are any (TS 33.501
    // §13.2.4.7). What the peer SEPP itself sent is protected by the JWE.
    let mut changes: Vec<ModificationsBlockPayload> = Vec::new();
    // sepp-08: every entry's `tag` must equal the JWE Authentication Tag
    // (TS 33.501 §13.2.4.5.1); entries are not chained to the prior signature.
    let jwe_tag = &msg.reformatted_data.tag;
    for (i, jws) in msg.modifications_block.iter().enumerate() {
        // Locate the signer's registered ES256 public key by the JWS `kid`
        // (== signer identity FQDN). An unregistered or non-ES256 entry is
        // rejected: the symmetric session key is NOT accepted for the
        // modificationsBlock (TS 33.501 §13.2.4.6).
        let (alg, kid) = jose::jws_peek_header(jws).map_err(|e| {
            N32fUnprotectError::new(
                N32fErrorType::IntegrityCheckOnModificationsFailed,
                Some(message_id.clone()),
                format!("modificationsBlock[{i}] header: {e}"),
            )
        })?;
        if alg != "ES256" {
            let mut err = N32fUnprotectError::new(
                N32fErrorType::IntegrityCheckOnModificationsFailed,
                Some(message_id.clone()),
                format!(
                    "modificationsBlock[{i}] uses non-asymmetric alg [{}]",
                    jose::known_algorithm(&alg)
                ),
            );
            err.failed_modifications.extend(kid);
            return Err(err);
        }
        let signer_id = kid.ok_or_else(|| {
            N32fUnprotectError::new(
                N32fErrorType::IntegrityCheckOnModificationsFailed,
                Some(message_id.clone()),
                format!("modificationsBlock[{i}] missing signer kid"),
            )
        })?;
        let signer = normalized_sepp_fqdn(&signer_id);
        let own_keys = ctx.own_side.as_ref().and_then(|own| own.keys.get(&signer));
        let keys = own_keys.or_else(|| ctx.peer_verifying_keys.get(&signer));
        let keys = keys.ok_or_else(|| {
            let mut err = N32fUnprotectError::new(
                N32fErrorType::IntegrityCheckOnModificationsFailed,
                Some(message_id.clone()),
                format!("modificationsBlock[{i}] signer has no registered key"),
            );
            err.failed_modifications.push(signer_id.clone());
            err
        })?;
        let mut verified = Err(JoseError::Tampered);
        for key in keys {
            verified = verified.or_else(|_| jose::jws_verify_es256(key, jws));
        }
        let payload_bytes = verified.map_err(|e| {
            let mut err = N32fUnprotectError::new(
                N32fErrorType::IntegrityCheckOnModificationsFailed,
                Some(message_id.clone()),
                format!("modificationsBlock[{i}]: {e}"),
            );
            err.failed_modifications.push(signer_id.clone());
            err
        })?;
        let payload: ModificationsBlockPayload =
            serde_json::from_slice(&payload_bytes).map_err(|e| {
                N32fUnprotectError::new(
                    N32fErrorType::IntegrityCheckOnModificationsFailed,
                    Some(message_id.clone()),
                    format!("modificationsBlock[{i}] payload: {}", jose::json_error(&e)),
                )
            })?;
        // Bind the signed identity to the key used to verify it.
        if payload.identity != signer_id {
            let mut err = N32fUnprotectError::new(
                N32fErrorType::IntegrityCheckOnModificationsFailed,
                Some(message_id.clone()),
                format!("modificationsBlock[{i}] identity is not that of the key"),
            );
            err.failed_modifications.push(payload.identity.clone());
            return Err(err);
        }
        // sepp-08: each entry's tag MUST be the JWE Authentication Tag (replay
        // protection), not the previous entry's signature.
        if &payload.tag != jwe_tag {
            let mut err = N32fUnprotectError::new(
                N32fErrorType::IntegrityCheckOnModificationsFailed,
                Some(message_id.clone()),
                format!("modificationsBlock[{i}] tag does not bind to the JWE Authentication Tag"),
            );
            err.failed_modifications.push(payload.identity.clone());
            return Err(err);
        }
        changes.push(payload);
    }

    // --- AEAD decrypt; authenticates the AAD (integrity block) ---
    // The inbound message was originated by the PEER in `direction` (a request
    // or a response), so it is decrypted with the peer's session key for that
    // direction (selected by the peer's role). The IV is carried on the wire,
    // so only the key is needed here.
    let (key, _iv_salt) = ctx.unprotect_key(direction);
    let plaintext = jose::jwe_decrypt(key, &msg.reformatted_data).map_err(|e| {
        let error_type = match e {
            JoseError::Tampered => N32fErrorType::IntegrityCheckFailed,
            _ => N32fErrorType::DecipheringFailed,
        };
        N32fUnprotectError::new(error_type, Some(message_id.clone()), e.to_string())
    })?;
    let cipher_block: DataToIntegrityProtectAndCipherBlock = serde_json::from_slice(&plaintext)
        .map_err(|e| {
            N32fUnprotectError::new(
                N32fErrorType::DecipheringFailed,
                Some(message_id.clone()),
                format!(
                    "bad DataToIntegrityProtectAndCipherBlock: {}",
                    jose::json_error(&e)
                ),
            )
        })?;

    // --- sepp-02: anti-replay on the authenticated SEQ ---
    // The AEAD has authenticated the message; recover SEQ from the JWE nonce
    // (IV salt || SEQ) and reject a replayed or out-of-window SEQ. Run only
    // after a successful decrypt so a tampered message never advances the
    // window.
    let (_iv_salt, seq) = jose::jwe_iv_salt_and_seq(&msg.reformatted_data).ok_or_else(|| {
        N32fUnprotectError::new(
            N32fErrorType::IntegrityCheckFailed,
            Some(message_id.clone()),
            "malformed JWE nonce (expected IV salt(8) || SEQ(32-bit))",
        )
    })?;
    ctx.check_recv_seq(direction, seq).map_err(|reason| {
        N32fUnprotectError::new(
            N32fErrorType::IntegrityCheckFailed,
            Some(message_id.clone()),
            reason,
        )
    })?;

    // --- sepp-09: PLMN-ID consistency check ---
    // The sender's PLMN-ID (in the now-authenticated metaData) must be one of
    // the PLMN-IDs bound to this N32-f context (TS 33.501 §13.2.4.7). Skipped
    // when the message carries no PLMN-ID or no binding was established.
    if let Some(ref claimed) = integrity_block.meta_data.sender_plmn_id {
        if !ctx.peer_plmn_ids.is_empty() && !claimed.matches_any(&ctx.peer_plmn_ids) {
            return Err(N32fUnprotectError::new(
                N32fErrorType::PolicyMismatch,
                Some(message_id.clone()),
                "sender PLMN-ID is not bound to the N32-f context",
            ));
        }
    }

    let all_encrypted = |message: &DataToIntegrityProtectBlock| {
        check_encrypted(message, direction).map_err(|detail| {
            N32fUnprotectError::new(
                N32fErrorType::PolicyMismatch,
                Some(message_id.clone()),
                detail,
            )
        })
    };
    all_encrypted(&integrity_block)?;

    // --- The changes of the intermediaries, in their order, to the clear part ---
    if changes.iter().any(|entry| !entry.operations.is_empty()) {
        let of_request = ApiCall::of(&integrity_block);
        let call = of_request.as_ref().or(call);
        apply_changes(ctx, &mut integrity_block, &changes, direction, call)?;
        all_encrypted(&integrity_block)?;
    }

    // --- Reassemble the original request ---
    // Each HttpPayload leaf is applied back to the rebuilt body at its RFC 6901
    // pointer; encrypted leaves resolve `{encBlockIndex}` from the cipher block.
    let broken = |detail: String| {
        N32fUnprotectError::new(
            N32fErrorType::MessageReconstructionFailed,
            Some(message_id.clone()),
            detail,
        )
    };
    let bad_index = |index: &str| {
        broken(format!("encBlockIndex {index} out of range"))
            .because(FailureReason::InvalidIndexToEncryptedBlock)
    };
    // Several elements can refer to one encrypted value, so what they take
    // together is limited, before each copy. An answer can be larger than a
    // request may be, and each of its values has one reference.
    let mut budget = EncryptedValueBudget(plaintext.len().max(DEFAULT_MAX_REQUEST_BODY_SIZE));
    let mut decrypted = |index: usize| {
        let value = cipher_block
            .data_to_encrypt
            .get(index)
            .ok_or_else(|| bad_index(&index.to_string()))?;
        if !budget.take(json_len(value)) {
            return Err(broken("the encrypted values are too large".into()));
        }
        Ok(value.clone())
    };
    if let Some(line) = integrity_block.request_line.as_mut() {
        request_uri::restore(line, |index| decrypted(index).map_err(UriError::Value)).map_err(
            |e| match e {
                UriError::Value(e) => e,
                UriError::Uri(detail) => broken(detail),
            },
        )?;
    }
    let mut resolve = |value: &serde_json::Value| match value.get("encBlockIndex") {
        Some(serde_json::Value::Number(index)) => match enc_block_index(value) {
            Some(index) => decrypted(index),
            None => Err(bad_index(&index.to_string())),
        },
        _ => Ok(value.clone()),
    };
    let mut body_json: Option<serde_json::Value> = None;
    let mut body_raw: Option<Vec<u8>> = None;
    let mut parts = BinaryParts::default();

    for (n, element) in integrity_block.payload.iter().enumerate() {
        let here = |error: N32fUnprotectError| error.in_attribute(&element.ie_path);
        let bad_pointer =
            |detail: String| here(broken(detail).because(FailureReason::InvalidJsonPointer));
        match element.ie_value_location {
            IeLocation::Body => {
                let resolved = resolve(&element.value).map_err(here)?;
                let root = body_json.get_or_insert(serde_json::Value::Null);
                set_at_json_pointer(root, &element.ie_path, resolved).map_err(|detail| {
                    bad_pointer(format!(
                        "INVALID_JSON_POINTER of payload element {n}: {detail}"
                    ))
                })?;
            }
            IeLocation::MultipartBinary => {
                let value = resolve(&element.value).map_err(here)?;
                let serde_json::Value::String(value) = value else {
                    return Err(broken("a MULTIPART_BINARY value is not a string".into()));
                };
                if element.ie_path.is_empty() {
                    body_raw = Some(b64url_decode(&value).map_err(|e| broken(e.to_string()))?);
                } else if !["/contenttype", "/data"]
                    .iter()
                    .any(|name| element.ie_path.ends_with(name))
                {
                    return Err(bad_pointer(format!(
                        "INVALID_JSON_POINTER of payload element {n}: a binary part has \
                         contenttype and data"
                    )));
                } else {
                    parts.add(&element.ie_path, value).map_err(broken)?;
                }
            }
            // Not in the body: these are in the request line and the headers.
            _ => {}
        }
    }

    // sepp-06: reconstruct each header from its EncodedHttpHeaderValue. A
    // cleartext value is used as-is; an `{encBlockIndex}` reference resolves to
    // the corresponding encrypted leaf in the cipher block.
    let mut headers: HashMap<String, String> = HashMap::new();
    for (n, h) in integrity_block.headers.iter().enumerate() {
        let here = |error: N32fUnprotectError| error.in_attribute(&h.header);
        if !is_header_name(&h.header) {
            let error = broken(format!("header {n} has no valid name"));
            return Err(here(error.because(FailureReason::InvalidHttpHeader)));
        }
        let value = match &h.value {
            EncodedHttpHeaderValue::Plain(s) => s.clone(),
            EncodedHttpHeaderValue::Encrypted { enc_block_index } => {
                match decrypted(*enc_block_index).map_err(here)? {
                    serde_json::Value::String(s) => s,
                    other => other.to_string(),
                }
            }
        };
        // Twice one header is one with both values, as over HTTP (RFC 9110 §5.3).
        let known = headers
            .iter_mut()
            .find(|(name, _)| name.eq_ignore_ascii_case(&h.header));
        match known {
            Some((_, held)) => *held = format!("{held}, {value}"),
            None => {
                headers.insert(h.header.clone(), value);
            }
        }
    }

    if body_raw.is_some() && content_type(&headers).is_some_and(is_json) {
        return Err(broken("a JSON body has no payload elements".into()));
    }
    let multipart_type = content_type(&headers).is_some_and(is_multipart);
    let body = if integrity_block.payload.is_empty() {
        None
    } else if multipart_type || !parts.parts.is_empty() {
        let (true, Some(json), None) = (multipart_type, &body_json, &body_raw) else {
            return Err(broken(
                "the payload and the Content-Type do not agree on a multipart body".into(),
            ));
        };
        let (content_type, body) = parts.message(json).map_err(broken)?;
        headers.retain(|name, _| !name.eq_ignore_ascii_case("content-type"));
        headers.insert("content-type".to_string(), content_type);
        Some(body)
    } else {
        match body_json {
            Some(json) => Some(serde_json::to_vec(&json).map_err(|e| broken(e.to_string()))?),
            None => body_raw,
        }
    };

    Ok((integrity_block, headers, body, message_id))
}

/// Whether `name` is the name of an HTTP header (RFC 9110 §5.6.2 `token`).
fn is_header_name(name: &str) -> bool {
    let token = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
    !name.is_empty() && name.bytes().all(token)
}

/// Whether what must be encrypted is (TS 33.501 §5.9.3.3): the credentials in
/// the headers, a body of one element, and every value in the body of an answer.
/// The error does not have the value.
fn check_encrypted(
    message: &DataToIntegrityProtectBlock,
    direction: N32fDirection,
) -> Result<(), String> {
    for h in &message.headers {
        if let (Some(name), EncodedHttpHeaderValue::Plain(_)) =
            (credential_header(&h.header), &h.value)
        {
            return Err(format!("the header {name} is not encrypted"));
        }
    }
    for (n, element) in message.payload.iter().enumerate() {
        let required = match element.ie_value_location {
            IeLocation::Body => direction == N32fDirection::Response,
            IeLocation::MultipartBinary => {
                element.ie_path.is_empty()
                    || direction == N32fDirection::Response
                        && !element.ie_path.ends_with("/contenttype")
            }
            // Not used for the body.
            _ => false,
        };
        if required && enc_block_index(&element.value).is_none() {
            return Err(format!("the payload element {n} is not encrypted"));
        }
    }
    Ok(())
}

/// The binary parts of a received message, by the pointer of the attribute that
/// refers to each: its content type and its data, in the order of the message.
#[derive(Default)]
struct BinaryParts {
    parts: Vec<(String, Option<String>, Option<Vec<u8>>)>,
    /// Where the part of a pointer is in `parts`.
    at: HashMap<String, usize>,
}

impl BinaryParts {
    /// Take the value of a `MULTIPART_BINARY` element with a path.
    fn add(&mut self, path: &str, value: String) -> Result<(), String> {
        let (pointer, name) = path.rsplit_once('/').unwrap_or_default();
        let at = match self.at.get(pointer) {
            Some(at) => *at,
            None => {
                self.parts.push((pointer.to_string(), None, None));
                self.at.insert(pointer.to_string(), self.parts.len() - 1);
                self.parts.len() - 1
            }
        };
        let (_, content_type, data) = &mut self.parts[at];
        let twice = match name {
            "contenttype" => content_type.replace(value).is_some(),
            "data" => {
                let bytes = STANDARD
                    .decode(value)
                    .map_err(|_| "the data of a binary part is not base64")?;
                data.replace(bytes).is_some()
            }
            _ => return Err("a MULTIPART_BINARY path without contenttype or data".into()),
        };
        if twice {
            return Err("two values for one binary part".into());
        }
        Ok(())
    }

    /// The `multipart/related` body of `json` and these parts, with the
    /// `Content-Type` that names its boundary. The attributes of `json` have the
    /// Content-ID of each part.
    fn message(self, json: &serde_json::Value) -> Result<(String, Vec<u8>), String> {
        let mut parts: Vec<SbiPart> = Vec::new();
        let mut by_id: HashMap<&str, usize> = HashMap::new();
        for (pointer, content_type, data) in self.parts {
            let id = json
                .pointer(&format!("{pointer}/contentId"))
                .and_then(|id| id.as_str())
                .ok_or("no contentId for a binary part")?;
            let (Some(content_type), Some(data)) = (content_type, data) else {
                return Err("a binary part without its content type or its data".into());
            };
            // Both become header fields of the part.
            if [id, content_type.as_str()]
                .iter()
                .any(|v| v.is_empty() || v.chars().any(char::is_control))
            {
                return Err("a header field of a binary part is not valid".into());
            }
            let part = SbiPart {
                content_id: Some(id.to_string()),
                content_type: Some(content_type),
                data: data.into(),
            };
            // Several attributes can refer to one part.
            match by_id.get(id).map(|at| &parts[*at]) {
                Some(p) if p.content_type == part.content_type && p.data == part.data => {}
                Some(_) => return Err("two binary parts have the same Content-ID".into()),
                None => {
                    by_id.insert(id, parts.len());
                    parts.push(part);
                }
            }
        }
        let boundary = multipart::generate_boundary();
        Ok((
            multipart::content_type_with_boundary(&boundary),
            multipart::encode(Some(&json.to_string()), &parts, &boundary),
        ))
    }
}

/// Verify and remove PRINS protection from a received N32-f *request*
/// (N32fReformattedReqMsg), reconstructing the original SBI request.
pub fn unprotect_message(
    ctx: &PrinsContext,
    msg: &N32fReformattedMessage,
) -> Result<ReconstructedRequest, N32fUnprotectError> {
    let (integrity_block, headers, body, message_id) =
        unprotect_common(ctx, msg, N32fDirection::Request, None)?;
    let request_line = integrity_block.request_line.ok_or_else(|| {
        N32fUnprotectError::new(
            N32fErrorType::MessageReconstructionFailed,
            Some(message_id.clone()),
            "N32-f request message carries no requestLine",
        )
    })?;
    let url = join_request_line(&request_line);
    log::info!(
        "PRINS unprotect OK: {} (n32fContextId={}, msg_id={})",
        logged_method(&request_line.method),
        ctx.local_context_id,
        logged_id(&message_id)
    );
    Ok(ReconstructedRequest {
        method: request_line.method.clone(),
        url,
        headers,
        body,
        message_id,
    })
}

/// Verify and remove PRINS protection from a received N32-f *response*
/// (N32fReformattedRspMsg), reconstructing the original SBI response. It must
/// answer the request with message ID `request_id` (TS 33.501 §13.2.4.3.1.2),
/// and `ctx` is the context that request was protected with. `call` is its service
/// operation ([`call_of`]): without it no intermediary may change the answer.
pub fn unprotect_response_message(
    ctx: &PrinsContext,
    msg: &N32fReformattedMessage,
    request_id: &str,
    call: Option<&ApiCall>,
) -> Result<ReconstructedResponse, N32fUnprotectError> {
    let (integrity_block, headers, body, message_id) =
        unprotect_common(ctx, msg, N32fDirection::Response, call)?;
    if !same_message_id(&message_id, request_id) {
        return Err(N32fUnprotectError::new(
            N32fErrorType::IntegrityCheckFailed,
            Some(message_id),
            "the N32-f response has the message ID of another request",
        ));
    }
    let status_line = integrity_block.status_line.ok_or_else(|| {
        N32fUnprotectError::new(
            N32fErrorType::MessageReconstructionFailed,
            Some(message_id.clone()),
            "N32-f response message carries no statusLine",
        )
    })?;
    // statusLine is a string; take the leading integer status code (e.g. "200"
    // or "200 OK").
    let status_code = status_line
        .split_whitespace()
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| {
            N32fUnprotectError::new(
                N32fErrorType::MessageReconstructionFailed,
                Some(message_id.clone()),
                "malformed statusLine",
            )
        })?;
    log::info!(
        "PRINS unprotect response OK: {status_code} (msg_id={})",
        logged_id(&message_id)
    );
    Ok(ReconstructedResponse {
        status_code,
        headers,
        body,
        message_id,
    })
}

/// Apply the `changes` of the intermediaries to the clear part of a message (TS 33.501
/// §13.2.4.7). The operator of an intermediary on the side of the sending SEPP is the
/// one in `authorizedIpxId`, and the policy of the peer says what it may change. For an
/// intermediary on the side of this SEPP the configuration does. When the sending SEPP
/// authorizes none, nobody may change the message.
///
/// TS 29.573 §5.3.2.3, step 4 of the receiving SEPP: "Apply the modifications as a JSON
/// patch in the DataToIntegrityProtectBlock (from the decoded "aad" part)". The body is
/// formed after that (step 5), "from the decrypted ciphertext and the decoded integrity
/// verified "aad" block possibly modified as described in step 4".
fn apply_changes(
    ctx: &PrinsContext,
    message: &mut DataToIntegrityProtectBlock,
    changes: &[ModificationsBlockPayload],
    direction: N32fDirection,
    call: Option<&ApiCall>,
) -> Result<(), N32fUnprotectError> {
    let id = Some(message.meta_data.message_id.clone());
    let refuse = |error_type, detail: String, entry: &ModificationsBlockPayload| {
        let mut err = N32fUnprotectError::new(error_type, id.clone(), detail);
        err.failed_modifications.push(entry.identity.clone());
        err
    };
    let authorized = message.meta_data.authorized_ipx_id.as_str();
    let none = authorized.is_empty() || authorized == AUTHORIZED_IPX_ID_NONE;
    let authorized = normalized_sepp_fqdn(authorized);
    let mut count = 0;
    for (i, entry) in changes.iter().enumerate() {
        if entry.operations.is_empty() {
            continue;
        }
        let signer = normalized_sepp_fqdn(&entry.identity);
        let own = ctx
            .own_side
            .as_ref()
            .filter(|own| own.keys.contains_key(&signer));
        let (list, operator) = match own {
            Some(own) => (&own.modifiable, own.operator.clone().unwrap_or_default()),
            None => (&*ctx.peer_modifiable, authorized.clone()),
        };
        if none || !is_node_of(&signer, &operator) {
            return Err(refuse(
                N32fErrorType::IntegrityCheckOnModificationsFailed,
                format!("modificationsBlock[{i}] signer is not of the authorizedIpxId"),
                entry,
            ));
        }
        count += entry.operations.len();
        if count > MAX_OPERATIONS {
            return Err(refuse(
                N32fErrorType::ModificationsInstructionsFailed,
                format!("more than {MAX_OPERATIONS} operations"),
                entry,
            ));
        }
        for (n, operation) in entry.operations.iter().enumerate() {
            let permitted =
                |ie: (IeLocation, &str)| may_change(list, &operator, call, direction, ie);
            intermediary::apply(message, operation, permitted).map_err(|e| match e {
                ChangeError::NotPermitted => refuse(
                    N32fErrorType::PolicyMismatch,
                    format!("modificationsBlock[{i}] operation {n} not permitted by policy"),
                    entry,
                ),
                ChangeError::Invalid(why) => refuse(
                    N32fErrorType::ModificationsInstructionsFailed,
                    format!("modificationsBlock[{i}] operation {n}: {why}"),
                    entry,
                ),
            })?;
        }
    }
    log::debug!(
        "{count} changes of intermediaries applied (n32fContextId={})",
        ctx.local_context_id
    );
    Ok(())
}

/// The service operation of a request that this SEPP has protected.
pub fn call_of(msg: &N32fReformattedMessage) -> Option<ApiCall> {
    let clear = b64url_decode(msg.reformatted_data.aad.as_ref()?).ok()?;
    ApiCall::of(&serde_json::from_slice(&clear).ok()?)
}

// ============================================================================
// Helpers
// ============================================================================

/// Escape one RFC 6901 reference token (`~` -> `~0`, `/` -> `~1`).
fn rfc6901_escape(token: &str) -> String {
    token.replace('~', "~0").replace('/', "~1")
}

/// Unescape one RFC 6901 reference token (`~1` -> `/`, `~0` -> `~`).
fn rfc6901_unescape(token: &str) -> String {
    token.replace("~1", "/").replace("~0", "~")
}

/// Recursively flatten a JSON body into one `N32fPayloadElement` per leaf,
/// keyed by its RFC 6901 JSON Pointer. Every leaf is moved into `cipher_block`
/// and emitted as an `{encBlockIndex}` reference. An array and an empty object
/// are one leaf each. So is an object with a key that is a SUPI or a GPSI, as its
/// keys would be in the clear otherwise ([`is_subscriber_id`]). The receiver
/// restores the same JSON value.
fn flatten_body_leaves(
    value: &serde_json::Value,
    pointer: String,
    cipher_block: &mut DataToIntegrityProtectAndCipherBlock,
    out: &mut Vec<N32fPayloadElement>,
) {
    match value {
        serde_json::Value::Object(map)
            if !map.is_empty() && !map.keys().any(|k| is_subscriber_id(k)) =>
        {
            for (k, v) in map {
                let child = format!("{pointer}/{}", rfc6901_escape(k));
                flatten_body_leaves(v, child, cipher_block, out);
            }
        }
        leaf => out.push(N32fPayloadElement {
            ie_path: pointer,
            ie_value_location: IeLocation::Body,
            value: cipher_block.reference(leaf.clone()),
        }),
    }
}

/// Apply `value` at the RFC 6901 `pointer` in `root`, creating intermediate
/// objects as needed. An empty pointer replaces the whole document. A pointer
/// that is non-empty but does not start with '/' is rejected as malformed
/// (INVALID_JSON_POINTER).
fn set_at_json_pointer(
    root: &mut serde_json::Value,
    pointer: &str,
    value: serde_json::Value,
) -> Result<(), String> {
    if pointer.is_empty() {
        *root = value;
        return Ok(());
    }
    let Some(rest) = pointer.strip_prefix('/') else {
        return Err("pointer must be empty or start with '/'".to_string());
    };
    let tokens: Vec<String> = rest.split('/').map(rfc6901_unescape).collect();
    let mut current = root;
    for token in &tokens[..tokens.len() - 1] {
        if !current.is_object() {
            *current = serde_json::json!({});
        }
        current = current
            .as_object_mut()
            .expect("coerced to object above")
            .entry(token.clone())
            .or_insert(serde_json::Value::Null);
    }
    let last = tokens.last().expect("pointer has at least one token");
    if !current.is_object() {
        *current = serde_json::json!({});
    }
    current
        .as_object_mut()
        .expect("coerced to object above")
        .insert(last.clone(), value);
    Ok(())
}

/// Split an SBI request URL into the `RequestLine` fields (scheme / authority /
/// path / queryFragment), fixing `protocolVersion` at "2" (TS 29.573
/// §6.2.5.2.6). Relative request targets (the common case) leave scheme and
/// authority empty. The query is everything after the first '?', stored without
/// the leading delimiter so [`join_request_line`] reproduces the URL exactly.
fn build_request_line(method: &str, url: &str) -> RequestLine {
    let (scheme, after_scheme) = match url.find("://") {
        Some(pos) => (url[..pos].to_string(), &url[pos + 3..]),
        None => (String::new(), url),
    };
    let (authority, path_and_query) = if scheme.is_empty() {
        (String::new(), after_scheme)
    } else {
        match after_scheme.find('/') {
            Some(p) => (after_scheme[..p].to_string(), &after_scheme[p..]),
            None => (after_scheme.to_string(), ""),
        }
    };
    let (path, query_fragment) = match path_and_query.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q.to_string())),
        None => (path_and_query.to_string(), None),
    };
    RequestLine {
        method: method.to_string(),
        scheme,
        authority,
        path,
        protocol_version: "2".to_string(),
        query_fragment,
        path_query_protect_ind: None,
    }
}

/// Re-join a `RequestLine` into the original SBI request URL.
fn join_request_line(rl: &RequestLine) -> String {
    let mut url = String::new();
    if !rl.scheme.is_empty() {
        url.push_str(&rl.scheme);
        url.push_str("://");
        url.push_str(&rl.authority);
    } else if !rl.authority.is_empty() {
        url.push_str(&rl.authority);
    }
    url.push_str(&rl.path);
    if let Some(q) = &rl.query_fragment {
        url.push('?');
        url.push_str(q);
    }
    url
}

/// Whether two message IDs are the same 64-bit integer, which is written as 1 to
/// 16 hexadecimal digits of either case (TS 29.573 Table 6.2.5.2.9-1).
fn same_message_id(a: &str, b: &str) -> bool {
    match (u64::from_str_radix(a, 16), u64::from_str_radix(b, 16)) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    }
}

/// An `n32fContextId` or a message ID that the peer sent, for a log line: 1 to 16
/// hexadecimal digits (TS 29.573 Table 6.2.5.2.9-1), or "malformed".
pub(crate) fn logged_id(id: &str) -> &str {
    let well_formed = (1..=16).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_hexdigit());
    if well_formed {
        id
    } else {
        "malformed"
    }
}

/// A name that the peer gives a SEPP or an RI, for a log line and an error text:
/// an FQDN (TS 29.571 Table 5.2.2-1), or "malformed".
pub(crate) fn logged_fqdn(name: &str) -> &str {
    let (host, top) = name
        .strip_suffix('.')
        .unwrap_or(name)
        .rsplit_once('.')
        .unwrap_or_default();
    let label = |label: &str| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    let well_formed = name.len() <= 253
        && host.split('.').all(label)
        && (2..=63).contains(&top.len())
        && top.bytes().all(|b| b.is_ascii_alphabetic());
    if well_formed {
        name
    } else {
        "malformed"
    }
}

/// The service that a request URI is for, for a log line: the first path segment
/// that is the name of a 3GPP service, or "unknown".
pub(crate) fn logged_service(url: &str) -> &'static str {
    let path = url.split(['?', '#']).next().unwrap_or_default();
    path.split('/')
        .find_map(SbiServiceType::from_name)
        .map_or("unknown", |service| service.to_name())
}

/// The method of a message, for a log line: a known one (RFC 9110 §9.3,
/// RFC 5789), or "unknown".
pub(crate) fn logged_method(method: &str) -> &'static str {
    const KNOWN: [&str; 9] = [
        "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE",
    ];
    let known = KNOWN
        .into_iter()
        .find(|known| known.eq_ignore_ascii_case(method));
    known.unwrap_or("unknown")
}

/// Generate a unique message ID for n32f-error correlation
fn generate_message_id() -> String {
    use rand::Rng as _;
    let r: u64 = rand::rng().random();
    format!("{r:016x}")
}

/// Generate an N32-f context ID
pub fn generate_n32f_context_id() -> String {
    use rand::Rng as _;
    let r: u64 = rand::rng().random();
    format!("{r:016x}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::SigningKey;

    const SENDER_FQDN: &str = "sepp.home.example.com";
    const RECEIVER_FQDN: &str = "sepp.visited.example.com";

    fn es256_keypair() -> (Arc<SigningKey>, VerifyingKey) {
        use p256::elliptic_curve::rand_core::OsRng;
        let sk = SigningKey::random(&mut OsRng);
        let vk = *sk.verifying_key();
        (Arc::new(sk), vk)
    }

    /// Shared N32-f key material both peers derive from the same 64-octet
    /// master and canonical context ID (TS 33.501 §13.2.4.4.1).
    fn shared_material() -> N32fKeyMaterial {
        crate::n32c_handler::derive_n32f_key_material(&[0x42u8; 64], "ctx-local-1111-ctx-peer-2222")
    }

    /// Build a sender/receiver PrinsContext pair sharing the N32-f key
    /// hierarchy with MIRRORED roles (sender = initiator/parallel, receiver =
    /// responder/reverse).
    fn ctx_pair() -> (PrinsContext, PrinsContext) {
        let km = shared_material();
        let kid = format!("kid-{}", generate_n32f_context_id());
        let sender = PrinsContext::new(
            "ctx-local-1111",
            "ctx-peer-2222",
            km.clone(),
            N32fRole::Initiator,
            kid.clone(),
            SENDER_FQDN,
        );
        let receiver = PrinsContext::new(
            "ctx-peer-2222",
            "ctx-local-1111",
            km,
            N32fRole::Responder,
            kid,
            RECEIVER_FQDN,
        );
        (sender, receiver)
    }

    /// Append what an intermediary adds to a message: its `operations`, signed with
    /// `key` under the name `kid`, as `identity`.
    fn modify(
        msg: &mut N32fReformattedMessage,
        key: &SigningKey,
        [kid, identity]: [&str; 2],
        operations: Vec<serde_json::Value>,
    ) {
        let payload = ModificationsBlockPayload {
            identity: identity.to_string(),
            operations,
            tag: msg.reformatted_data.tag.clone(),
        };
        let payload = serde_json::to_vec(&payload).unwrap();
        let entry = jose::jws_sign_es256(key, &payload, Some(kid)).unwrap();
        msg.modifications_block.push(entry);
    }

    /// A message without `modificationsBlock` is taken, and this SEPP sends it
    /// without, in both directions (TS 29.573 Table 6.2.5.2.2-1).
    #[test]
    fn a_message_without_a_modifications_block_is_taken() {
        let (sender, receiver) = ctx_pair();
        let sent = protect_message(&sender, "POST", "/x", &[], Some(&sample_body())).unwrap();
        let json = serde_json::to_value(&sent).unwrap();
        assert!(json.get("modificationsBlock").is_none(), "{json}");
        let got = unprotect_message(&receiver, &sent).unwrap();
        let answer = protect_response_message(&receiver, &got.message_id, 204, &[], None).unwrap();
        assert!(answer.modifications_block.is_empty());
        unprotect_response_message(&sender, &answer, &got.message_id, None).unwrap();
    }

    /// At the limit the counter stops, whoever asks: no value comes twice.
    #[test]
    fn no_seq_is_used_twice_at_the_limit() {
        let state = SeqState::starting_at(u32::MAX - 100);
        let mut used: Vec<u32> = std::thread::scope(|scope| {
            let tasks: Vec<_> = (0..8)
                .map(|_| {
                    let next = || state.next(N32fDirection::Request).ok();
                    scope.spawn(move || (0..50).filter_map(|_| next()).collect::<Vec<_>>())
                })
                .collect();
            tasks.into_iter().flat_map(|t| t.join().unwrap()).collect()
        });
        used.sort_unstable();
        assert_eq!(used, (u32::MAX - 100..u32::MAX).collect::<Vec<_>>());
        assert!(state.next(N32fDirection::Request).is_err());
        assert!(state.next(N32fDirection::Response).is_ok());
        state.close();
        assert!(state.next(N32fDirection::Response).is_err());
    }

    #[test]
    fn a_renewal_is_due_at_half_of_the_seq_values_of_either_side() {
        let state = SeqState::starting_at(RENEW_AT - 1);
        assert!(!state.renewal_due());
        state.next(N32fDirection::Response).unwrap();
        assert!(state.renewal_due());

        let (sender, receiver) = ctx_pair();
        for (seq, due) in [(RENEW_AT - 1, false), (RENEW_AT, true)] {
            receiver
                .check_recv_seq(N32fDirection::Request, seq)
                .unwrap();
            assert_eq!(receiver.seq.renewal_due(), due);
        }
        assert!(!sender.seq.renewal_due());
    }

    /// The part of `msg` that is not encrypted.
    fn clear_part(msg: &N32fReformattedMessage) -> DataToIntegrityProtectBlock {
        let aad = b64url_decode(msg.reformatted_data.aad.as_ref().unwrap()).unwrap();
        serde_json::from_slice(&aad).unwrap()
    }

    /// The credentials of a message are encrypted, whatever the policy says and
    /// however their header is written (TS 33.501 §5.9.3.3).
    #[test]
    fn credentials_are_encrypted_in_requests_and_answers() {
        let (sender, receiver) = ctx_pair();
        let headers: Vec<(String, String)> = [
            ("authorization", "Bearer secret-1"),
            ("3gpp-Sbi-Client-Credentials", "secret-2"),
            ("3GPP-SBI-SOURCE-NF-CLIENT-CREDENTIALS", "secret-3"),
            ("x-other", "readable"),
        ]
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .into();
        let wanted: HashMap<_, _> = headers.iter().cloned().collect();

        let request = protect_message(&sender, "GET", "/x", &headers, None).unwrap();
        let answer = protect_response_message(&receiver, "1", 200, &headers, None).unwrap();
        for msg in [&request, &answer] {
            let clear = serde_json::to_string(&clear_part(msg)).unwrap();
            assert!(!clear.contains("secret"), "{clear}");
            assert!(clear.contains("readable"), "{clear}");
        }
        assert_eq!(
            unprotect_message(&receiver, &request).unwrap().headers,
            wanted
        );
        let got = unprotect_response_message(&sender, &answer, "1", None).unwrap();
        assert_eq!(got.headers, wanted);
    }

    /// Nothing of a request but names is readable: not the location or a SUPI in
    /// its body, a SUPI in its path, a value of its query, or an object with GPSIs
    /// as keys. The target NF gets the request as it was.
    #[test]
    fn a_request_has_only_names_in_the_clear() {
        let (sender, receiver) = ctx_pair();
        let headers: Vec<(String, String)> = [
            ("content-type", "application/json"),
            ("3gpp-Sbi-Correlation-Info", "imsi-001010000000001"),
            ("3GPP-SBI-DISCOVERY-supi", "imsi-001010000000001"),
            ("3gpp-Sbi-Discovery-tai", "secret-tac"),
        ]
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .into();
        for (method, url, body, names) in [
            (
                "POST",
                "/nsmf-pdusession/v1/pdu-sessions",
                Some(
                    r#"{"supi":"imsi-001010000000001","ueLocation":{"nrLocation":{"ncgi":{"nrCellId":"secret-cell"}}}}"#,
                ),
                &["/ueLocation/nrLocation/ncgi/nrCellId", "pdu-sessions"][..],
            ),
            (
                "GET",
                "/nudm-sdm/v2/imsi-001010000000001/am-data?plmn-id=%7B%22mcc%22:%22secret%22%7D",
                None,
                &["/am-data", "plmn-id="][..],
            ),
            // 5GVnGroupConfiguration of Nudm_PP.
            (
                "PUT",
                "/nudm-pp/v1/5g-vn-groups/extgroupid-1@example.org",
                Some(
                    r#"{"5gVnGroupData":{"dnn":"secret-dnn"},"membersData":{"msisdn-15551234567":{}}}"#,
                ),
                &["/membersData", "/5gVnGroupData/dnn"][..],
            ),
            (
                "POST",
                "https://smf.example.org/cb/imsi-001010000000001?t=secret",
                None,
                &["/cb/"][..],
            ),
        ] {
            let bytes = body.map(str::as_bytes);
            let msg = protect_message(&sender, method, url, &headers, bytes).unwrap();
            let clear = serde_json::to_string(&clear_part(&msg)).unwrap();
            for hidden in ["001010000000001", "15551234567", "secret"] {
                assert!(!clear.contains(hidden), "{hidden}: {clear}");
            }
            assert!(names.iter().all(|name| clear.contains(name)), "{clear}");
            let got = unprotect_message(&receiver, &msg).unwrap();
            assert_eq!((got.method.as_str(), got.url.as_str()), (method, url));
            assert_eq!(got.headers, headers.iter().cloned().collect());
            assert_eq!(got.body.as_deref(), bytes);
        }
    }

    /// The `Location` of an answer, a redirect too, is encrypted, and the consumer
    /// NF gets it byte for byte.
    #[test]
    fn the_location_of_an_answer_is_encrypted() {
        let (sender, receiver) = ctx_pair();
        for (status, name, location) in [
            (
                201,
                "location",
                "https://udm/nudm-sdm/v2/imsi-001010000000001/sdm-subscriptions/1",
            ),
            (
                307,
                "Location",
                "/nudm-sdm/v2/imsi%2D001010000000001/am-data?a=%7B%22b%22:1%7D",
            ),
            (
                308,
                "Location",
                "https://udm-2/nudm-sdm/v2/imsi-001010000000001/am-data",
            ),
            (200, "Content-Location", "/x/imsi-001010000000001"),
        ] {
            let headers = vec![(name.to_string(), location.to_string())];
            let msg = protect_response_message(&receiver, "1", status, &headers, None).unwrap();
            let clear = serde_json::to_string(&clear_part(&msg)).unwrap();
            assert!(!clear.contains("001010000000001"), "{clear}");
            let got = unprotect_response_message(&sender, &msg, "1", None).unwrap();
            assert_eq!(
                (got.status_code, &got.headers[name][..]),
                (status, location)
            );
        }
    }

    /// An error about the URI of a request does not have a part of it.
    #[test]
    fn a_request_uri_that_cannot_be_put_together_is_refused() {
        let (sender, receiver) = ctx_pair();
        let refused = protect_message(&sender, "GET", r#"/x?a={"encBlockIndex":0}"#, &[], None);
        assert!(
            matches!(refused, Err(JoseError::UnsupportedUri(_))),
            "{refused:?}"
        );
        for value in ["imsi-1/am-data", "imsi-1?a", ""] {
            let msg = protect_message(&sender, "GET", "/nudm-sdm/v2/x/nssai", &[], None).unwrap();
            let cipher = DataToIntegrityProtectAndCipherBlock {
                data_to_encrypt: vec![value.into()],
            };
            let msg = seal(&sender, N32fDirection::Request, &clear_part(&msg), &cipher).unwrap();
            let error = unprotect_message(&receiver, &msg).expect_err(value);
            assert_eq!(error.error_type, N32fErrorType::MessageReconstructionFailed);
            assert!(!error.detail.contains("imsi"), "{error}");
        }
    }

    /// Every value in the body of an answer is encrypted without any policy, and
    /// the consumer NF gets the body as it was.
    #[test]
    fn the_body_of_an_answer_is_encrypted() {
        let (sender, receiver) = ctx_pair();
        let json = r#"{"5gAuthData":{"hxresStar":"secret-2","rand":"secret-1"},"kseaf":"secret-3","list":[{"key":"secret-4"}],"supi":"imsi-secret-5"}"#;
        let parts = [part("n2", "a/b", b"secret-6")];
        let multipart = multipart::encode(
            Some(r#"{"a":"secret-7","n2":{"contentId":"n2"}}"#),
            &parts,
            "b",
        );
        for (content_type, body) in [
            ("application/json", json.as_bytes()),
            ("application/problem+json", json.as_bytes()),
            ("text/plain", b"secret-8"),
            // JSON text, but not declared as such: it crosses byte for byte.
            ("text/plain", br#"{ "a" : "secret-9" }"#),
            (MULTIPART, &multipart),
        ] {
            let headers = typed(content_type);
            let msg = protect_response_message(&receiver, "1", 200, &headers, Some(body)).unwrap();
            let clear = clear_part(&msg);
            for element in &clear.payload {
                assert!(
                    enc_block_index(&element.value).is_some()
                        || element.ie_path.ends_with("/contenttype"),
                    "{content_type}: {element:?}"
                );
            }
            let got = unprotect_response_message(&sender, &msg, "1", None).unwrap();
            let got_body = got.body.unwrap();
            if content_type == MULTIPART {
                let got_type = super::content_type(&got.headers).unwrap();
                let got = multipart::decode(got_type, &got_body).unwrap();
                assert_eq!(&got.parts[0].data[..], b"secret-6");
                assert!(got.json.unwrap().contains("secret-7"));
            } else {
                assert_eq!(got_body, body, "{content_type}");
            }
        }

        // An answer may be larger than a request.
        let large = format!(
            r#"{{"a":"{}"}}"#,
            "x".repeat(2 * DEFAULT_MAX_REQUEST_BODY_SIZE)
        );
        let headers = typed("application/json");
        let msg = protect_response_message(&receiver, "1", 200, &headers, Some(large.as_bytes()));
        let got = unprotect_response_message(&sender, &msg.unwrap(), "1", None).unwrap();
        assert!(got.body.unwrap() == large.as_bytes());
    }

    /// The keys of an object in an answer are in the clear, but not those that
    /// are a SUPI or a GPSI: such an object is one encrypted element.
    #[test]
    fn subscriber_identifiers_that_are_keys_are_encrypted() {
        for (key, wanted) in [
            ("imsi-00101", true),
            ("imsi-001010000000001", true),
            ("nai-user@example.org", true),
            ("gci-1", true),
            ("gli-1", true),
            ("msisdn-15551234567", true),
            ("extid-a@example.org", true),
            ("imsi-0010", false),
            ("imsi-0010100000000012", false),
            ("imsi-00101000000000x", false),
            ("msisdn-", false),
            ("nai-", false),
            ("extid-a", false),
            ("extid-a@", false),
            ("extid-a@b@c", false),
            ("extgroupid-a@b", false),
            ("imsi", false),
            ("supi", false),
            ("some-key", false),
            ("001010000000001", false),
        ] {
            assert_eq!(is_subscriber_id(key), wanted, "{key}");
        }

        let (sender, receiver) = ctx_pair();
        let headers = typed("application/json");
        for (body, paths) in [
            // UeIdentifiers of Nudm_SDM, keyed by GPSI.
            (
                r#"{"ueIdList":{"msisdn-15551234567":{"supiList":["imsi-001010000000001"]}}}"#,
                &["/ueIdList"][..],
            ),
            // UeACResponseData of Nnsacf_NSAC, keyed by SUPI, with a key of
            // another form in the same object.
            (
                r#"{"acuFailureList":{"imsi-001010000000001":[{"reason":"X"}],"other":[]},"n":1}"#,
                &["/acuFailureList", "/n"][..],
            ),
            (r#"{"imsi-001010000000001":{}}"#, &[""][..]),
            (
                r#"{"a":{"b":{"extid-a@example.org":null},"c":2}}"#,
                &["/a/b", "/a/c"][..],
            ),
            (
                r#"{"a":{"b":1,"some-key":{"c":2}}}"#,
                &["/a/b", "/a/some-key/c"][..],
            ),
        ] {
            let bytes = Some(body.as_bytes());
            let msg = protect_response_message(&receiver, "1", 200, &headers, bytes).unwrap();
            let clear = clear_part(&msg);
            let got: Vec<&str> = clear.payload.iter().map(|e| e.ie_path.as_str()).collect();
            assert_eq!(got, paths, "{body}");
            let all = clear.payload.iter().map(|e| enc_block_index(&e.value));
            assert!(all.into_iter().all(|index| index.is_some()), "{body}");
            let got = unprotect_response_message(&sender, &msg, "1", None).unwrap();
            assert_eq!(String::from_utf8(got.body.unwrap()).unwrap(), body);
        }

        // The elements of a binary part have the pointer to it in the clear.
        let parts = [part("n2", "a/b", b"x")];
        for (json, sent) in [
            (
                r#"{"m":{"imsi-001010000000001":{"contentId":"n2"}}}"#,
                false,
            ),
            (r#"{"m":[{"gci-1":{"contentId":"n2"}}]}"#, false),
            (r#"{"m":[{"some-key":{"contentId":"n2"}}]}"#, true),
        ] {
            let body = multipart::encode(Some(json), &parts, "b");
            let headers = typed(MULTIPART);
            let got = protect_response_message(&receiver, "1", 200, &headers, Some(&body));
            assert_eq!(got.is_ok(), sent, "{json}: {:?}", got.err());
        }
    }

    /// A message with something in the clear that must be encrypted is
    /// POLICY_MISMATCH, and the error does not have the value.
    #[test]
    fn a_message_with_a_clear_credential_or_answer_is_refused() {
        let (sender, receiver) = ctx_pair();
        let index = || serde_json::json!({ "encBlockIndex": 0 });
        let refused = |direction, content_type: &str, header: Option<&str>, payload| {
            let (from, to) = match direction {
                N32fDirection::Request => (&sender, &receiver),
                N32fDirection::Response => (&receiver, &sender),
            };
            let headers = typed(content_type);
            let msg = match direction {
                N32fDirection::Request => protect_message(from, "POST", "/x", &headers, None),
                N32fDirection::Response => protect_response_message(from, "1", 200, &headers, None),
            };
            let mut block = clear_part(&msg.unwrap());
            block.headers.extend(header.map(|name| HttpHeader {
                header: name.to_string(),
                value: EncodedHttpHeaderValue::Plain("secret".into()),
            }));
            block.payload = serde_json::from_value(payload).unwrap();
            let cipher = DataToIntegrityProtectAndCipherBlock {
                data_to_encrypt: vec!["AAAA".into()],
            };
            let msg = seal(from, direction, &block, &cipher).unwrap();
            match direction {
                N32fDirection::Request => unprotect_message(to, &msg).err(),
                N32fDirection::Response => unprotect_response_message(to, &msg, "1", None).err(),
            }
        };
        let element = |path: &str, location: &str, value: serde_json::Value| serde_json::json!({ "iePath": path, "ieValueLocation": location, "value": value });
        let check = |what: &str, error: Option<N32fUnprotectError>| {
            let error = error.expect(what);
            assert_eq!(error.error_type, N32fErrorType::PolicyMismatch, "{what}");
            assert!(!error.detail.contains("secret"), "{what}: {error}");
        };
        let (request, response) = (N32fDirection::Request, N32fDirection::Response);
        let none = || serde_json::json!([]);
        for direction in [request, response] {
            for name in CREDENTIAL_HEADERS {
                for name in [name.to_string(), name.to_ascii_lowercase()] {
                    check(&name, refused(direction, "a/b", Some(&name), none()));
                }
            }
            let one = element("", "MULTIPART_BINARY", "c2VjcmV0".into());
            let payload = serde_json::json!([one]);
            check("one element", refused(direction, "a/b", None, payload));
        }
        let json = "application/json";
        let clear = |value| {
            serde_json::json!([element("/b", "BODY", index()), element("/a", "BODY", value)])
        };
        for value in [
            serde_json::json!("secret"),
            serde_json::json!({ "encBlockIndex": "0" }),
            serde_json::json!({}),
        ] {
            check("a value", refused(response, json, None, clear(value)));
        }
        let data = serde_json::json!([
            element("/n2/contentId", "BODY", index()),
            element("/n2/contenttype", "MULTIPART_BINARY", "a/b".into()),
            element("/n2/data", "MULTIPART_BINARY", "c2VjcmV0".into()),
        ]);
        check("a part", refused(response, MULTIPART, None, data));

        // The same forms with nothing in the clear that must not be.
        let encrypted = serde_json::json!([element("/a", "BODY", index())]);
        for direction in [request, response] {
            let error = refused(direction, json, Some("x-other"), encrypted.clone());
            assert!(error.is_none(), "{error:?}");
        }
    }

    /// A body that its media type says is JSON and that is not has no form in
    /// PRINS mode. An empty body is none.
    #[test]
    fn a_json_body_that_is_not_json_is_not_sent() {
        let (sender, receiver) = ctx_pair();
        let headers = typed("application/json");
        let refused = protect_message(&sender, "POST", "/x", &headers, Some(b"{"));
        assert!(
            matches!(refused, Err(JoseError::UnsupportedBody(_))),
            "{refused:?}"
        );
        let msg = protect_message(&sender, "POST", "/x", &headers, Some(b"")).unwrap();
        assert_eq!(unprotect_message(&receiver, &msg).unwrap().body, None);
    }

    fn sample_body() -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "supi": "imsi-001010000000001",
            "pei": "imeisv-1234567890123456",
            "nssai": {"sst": 1}
        }))
        .unwrap()
    }

    #[test]
    fn protect_unprotect_roundtrip() {
        let (sender, receiver) = ctx_pair();
        let headers = vec![("content-type".to_string(), "application/json".to_string())];

        let msg = protect_message(
            &sender,
            "POST",
            "/nudm-sdm/v1/supi",
            &headers,
            Some(&sample_body()),
        )
        .unwrap();

        // SUPI/PEI must not appear in the cleartext AAD
        let aad = b64url_decode(msg.reformatted_data.aad.as_ref().unwrap()).unwrap();
        let aad_str = String::from_utf8(aad).unwrap();
        assert!(!aad_str.contains("imsi-001010000000001"));
        assert!(!aad_str.contains("imeisv-1234567890123456"));
        // The names of the attributes are readable, no value is.
        assert!(aad_str.contains("/nssai/sst"));
        let payload = clear_part(&msg).payload;
        assert!(payload.iter().all(|e| enc_block_index(&e.value).is_some()));

        let rec = unprotect_message(&receiver, &msg).unwrap();
        assert_eq!(rec.method, "POST");
        assert_eq!(rec.url, "/nudm-sdm/v1/supi");
        let body: serde_json::Value = serde_json::from_slice(&rec.body.unwrap()).unwrap();
        assert_eq!(body["supi"], "imsi-001010000000001");
        assert_eq!(body["pei"], "imeisv-1234567890123456");
        assert_eq!(body["nssai"]["sst"], 1);
        assert_eq!(rec.headers.get("content-type").unwrap(), "application/json");
    }

    /// An object without attributes has no leaf below it, and is one itself. Other
    /// empty values cross too, in a request and in an answer.
    #[test]
    fn an_empty_object_crosses() {
        let (sender, receiver) = ctx_pair();
        for body in [
            "{}",
            "[]",
            "null",
            r#"{"a":{},"b":{"c":{}},"d":[{}]}"#,
            r#"{"a":[],"b":null,"c":{"d":[],"e":null},"f":[[],null,{"g":{}}]}"#,
        ] {
            let msg = protect_message(&sender, "POST", "/x", &[], Some(body.as_bytes())).unwrap();
            let got = unprotect_message(&receiver, &msg).unwrap().body.unwrap();
            assert_eq!(String::from_utf8(got).unwrap(), body);

            let bytes = Some(body.as_bytes());
            let msg = protect_response_message(&receiver, "1", 200, &[], bytes).unwrap();
            let got = unprotect_response_message(&sender, &msg, "1", None).unwrap();
            assert_eq!(String::from_utf8(got.body.unwrap()).unwrap(), body);
        }
    }

    /// N32-f response path (TS 29.573 §6.2.5.2.5): the receiving SEPP protects
    /// the target NF's HTTP response with statusLine + response-direction keys,
    /// and the sending SEPP recovers the original status/headers/body.
    #[test]
    fn protect_unprotect_response_roundtrip() {
        let (sender, receiver) = ctx_pair();

        // The receiving SEPP protects the target NF's HTTP response.
        let headers = vec![("content-type".to_string(), "application/json".to_string())];
        let body = serde_json::to_vec(&serde_json::json!({
            "supi": "imsi-001010000000001",
            "authType": "5G_AKA"
        }))
        .unwrap();
        let msg = protect_response_message(&receiver, "00ab", 200, &headers, Some(&body)).unwrap();

        // AAD carries statusLine (not requestLine).
        let aad = b64url_decode(msg.reformatted_data.aad.as_ref().unwrap()).unwrap();
        let block: DataToIntegrityProtectBlock = serde_json::from_slice(&aad).unwrap();
        assert_eq!(block.status_line.as_deref(), Some("200"));
        assert!(block.request_line.is_none());

        // The sending SEPP recovers the NF response.
        let rec = unprotect_response_message(&sender, &msg, "AB", None).unwrap();
        assert_eq!(rec.status_code, 200);
        let rbody: serde_json::Value = serde_json::from_slice(&rec.body.unwrap()).unwrap();
        assert_eq!(rbody["supi"], "imsi-001010000000001");
        assert_eq!(rbody["authType"], "5G_AKA");
        assert_eq!(rec.headers.get("content-type").unwrap(), "application/json");

        // A request-unprotect on a response message must fail (no requestLine).
        assert!(unprotect_message(&sender, &msg).is_err());

        // The answer to another request (TS 33.501 §13.2.4.3.1.2).
        let msg = protect_response_message(&receiver, "ac", 200, &headers, Some(&body)).unwrap();
        let err = unprotect_response_message(&sender, &msg, "ab", None).unwrap_err();
        assert_eq!(err.error_type, N32fErrorType::IntegrityCheckFailed);
        assert_eq!(err.message_id.as_deref(), Some("ac"));
        assert!(!same_message_id("x", "y"), "not an ID");
    }

    #[test]
    fn tampered_aad_detected_as_integrity_failure() {
        let (sender, receiver) = ctx_pair();
        let mut msg = protect_message(
            &sender,
            "POST",
            "/nudm-sdm/v1/supi",
            &[],
            Some(&sample_body()),
        )
        .unwrap();

        // Tamper with a cleartext field inside the integrity block
        let aad = b64url_decode(msg.reformatted_data.aad.as_ref().unwrap()).unwrap();
        let mut block: DataToIntegrityProtectBlock = serde_json::from_slice(&aad).unwrap();
        block.request_line.as_mut().unwrap().path = "/nudm-sdm/v1/EVIL".to_string();
        msg.reformatted_data.aad = Some(b64url_encode(&serde_json::to_vec(&block).unwrap()));

        let err = unprotect_message(&receiver, &msg).unwrap_err();
        assert_eq!(err.error_type, N32fErrorType::IntegrityCheckFailed);
    }

    #[test]
    fn tampered_ciphertext_detected() {
        let (sender, receiver) = ctx_pair();
        let mut msg = protect_message(
            &sender,
            "POST",
            "/nudm-sdm/v1/supi",
            &[],
            Some(&sample_body()),
        )
        .unwrap();
        let mut ct = b64url_decode(&msg.reformatted_data.ciphertext).unwrap();
        ct[0] ^= 0xff;
        msg.reformatted_data.ciphertext = b64url_encode(&ct);

        let err = unprotect_message(&receiver, &msg).unwrap_err();
        assert_eq!(err.error_type, N32fErrorType::IntegrityCheckFailed);
    }

    #[test]
    fn tampered_modifications_chain_detected() {
        let (sender, mut receiver) = ctx_pair();
        let mut msg = protect_message(
            &sender,
            "POST",
            "/nudm-sdm/v1/supi",
            &[],
            Some(&sample_body()),
        )
        .unwrap();

        // An entry whose payload is not what the intermediary signed
        let (ipx_sk, ipx_vk) = es256_keypair();
        let ipx_id = "ipx1.example.com";
        receiver.register_verifying_key(ipx_id, ipx_vk);
        let patch =
            |value| vec![serde_json::json!({"op":"replace","path":"/nssai/sst","value":value})];
        modify(&mut msg, &ipx_sk, [ipx_id; 2], patch(1));
        modify(&mut msg, &ipx_sk, [ipx_id; 2], patch(9));
        let other = msg.modifications_block.pop().unwrap();
        msg.modifications_block[0].payload = other.payload;

        let err = unprotect_message(&receiver, &msg).unwrap_err();
        assert_eq!(
            err.error_type,
            N32fErrorType::IntegrityCheckOnModificationsFailed
        );
        assert!(!err.failed_modifications.is_empty());
    }

    /// CORE C7 PROPERTY: a modificationsBlock entry forged with the *shared
    /// symmetric session key* (HS256) — which both peers know — must be
    /// rejected. Only an asymmetric (ES256) key signs an entry.
    #[test]
    fn symmetric_key_forged_entry_rejected() {
        let (sender, receiver) = ctx_pair();

        // A legitimately-encrypted message, with an entry forged using the shared
        // session key.
        let mut msg = protect_message(
            &sender,
            "POST",
            "/nudm-sdm/v1/supi",
            &[],
            Some(&sample_body()),
        )
        .unwrap();

        let forged_payload = ModificationsBlockPayload {
            identity: SENDER_FQDN.to_string(),
            operations: Vec::new(),
            tag: msg.reformatted_data.tag.clone(),
        };
        // Attacker knows the symmetric JWE session key (it's shared between
        // both peers) and forges an HS256 JWS — this is exactly the pre-fix
        // forgery. The request-direction session key is what both peers share.
        let shared_key = *receiver.unprotect_key(N32fDirection::Request).0;
        let forged = jose::jws_sign(
            &shared_key,
            &serde_json::to_vec(&forged_payload).unwrap(),
            Some(SENDER_FQDN),
        )
        .unwrap();
        msg.modifications_block.push(forged);

        let err = unprotect_message(&receiver, &msg).unwrap_err();
        // The HS256 alg is refused outright for the modificationsBlock.
        assert_eq!(
            err.error_type,
            N32fErrorType::IntegrityCheckOnModificationsFailed
        );
        assert!(err.detail.contains("non-asymmetric") || err.detail.contains("ES256"));
    }

    /// An entry from an entity whose public key is NOT registered must be
    /// rejected even if the ES256 signature is internally valid.
    #[test]
    fn unregistered_signer_rejected() {
        let (sender, receiver) = ctx_pair(); // does not know "rogue-ipx"
        let (rogue_sk, _rogue_vk) = es256_keypair();

        let mut msg = protect_message(
            &sender,
            "POST",
            "/nudm-sdm/v1/supi",
            &[],
            Some(&sample_body()),
        )
        .unwrap();
        modify(
            &mut msg,
            &rogue_sk,
            ["rogue-ipx.example.com", "rogue-ipx.example.com"],
            Vec::new(),
        );

        let err = unprotect_message(&receiver, &msg).unwrap_err();
        assert_eq!(
            err.error_type,
            N32fErrorType::IntegrityCheckOnModificationsFailed
        );
        assert!(err.detail.contains("no registered key"));
    }

    /// An entry whose JWS `kid` (verified-against key) disagrees with the
    /// signed `identity` in the payload is rejected (identity binding).
    #[test]
    fn identity_kid_mismatch_rejected() {
        let (sender, mut receiver) = ctx_pair();
        let (ipx_sk, ipx_vk) = es256_keypair();
        // Register the IPX key under its real identity...
        receiver.register_verifying_key("ipx-real.example.com", ipx_vk);

        let mut msg = protect_message(
            &sender,
            "POST",
            "/nudm-sdm/v1/supi",
            &[],
            Some(&sample_body()),
        )
        .unwrap();
        // ...but the payload claims a DIFFERENT identity than the kid.
        modify(
            &mut msg,
            &ipx_sk,
            ["ipx-real.example.com", "someone-else.example.com"],
            Vec::new(),
        );

        let err = unprotect_message(&receiver, &msg).unwrap_err();
        assert_eq!(
            err.error_type,
            N32fErrorType::IntegrityCheckOnModificationsFailed
        );
        assert!(err.detail.contains("identity"));
    }

    /// What an intermediary may change in these tests, in requests and in answers.
    fn modifiable(names: &[(&str, &str)]) -> Vec<ApiIeMapping> {
        let ies: Vec<_> = names
            .iter()
            .map(|(location, name)| {
                serde_json::json!({ "ieLoc": location, "ieType": "NONSENSITIVE",
                    "reqIe": name, "rspIe": name, "isModifiable": true })
            })
            .collect();
        serde_json::from_value(serde_json::json!([{
            "apiSignature": "{apiRoot}/nudm-uecm/v1/{ueId}/registrations",
            "apiMethod": "POST",
            "IeList": ies,
        }]))
        .unwrap()
    }

    /// #2945: a signature is of any of the keys that the intermediary has.
    #[test]
    fn an_intermediary_can_have_two_keys() {
        let (sender, mut receiver) = ctx_pair();
        let keys = [es256_keypair(), es256_keypair(), es256_keypair()];
        for (_, public) in &keys[..2] {
            receiver.register_verifying_key("RI.example.com.", *public);
        }
        for (n, (key, _)) in keys.iter().enumerate() {
            let mut msg = protect_message(&sender, "GET", "/x", &[], None).unwrap();
            modify(&mut msg, key, ["ri.example.com"; 2], vec![]);
            let got = unprotect_message(&receiver, &msg);
            assert_eq!(got.is_ok(), n < 2, "key {n}");
        }
    }

    const RI_A: &str = "node1.ri-a.example";
    const RI_B: &str = "node1.ri-b.example";

    /// Two SEPPs with an intermediary on each side, that may change `names`, and the
    /// keys of both.
    fn with_intermediaries(names: &[(&str, &str)]) -> [(PrinsContext, Arc<SigningKey>); 2] {
        let (mut a, mut b) = ctx_pair();
        let ((key_a, public_a), (key_b, public_b)) = (es256_keypair(), es256_keypair());
        let side = |operator: &str, node: &str, key| Intermediaries {
            operator: Some(operator.to_string()),
            keys: VerifyingKeys::from([(node.to_string(), vec![key])]),
            modifiable: modifiable(names),
            ..Default::default()
        };
        a.own_side = Some(Arc::new(side("ri-a.example", RI_A, public_a)));
        b.own_side = Some(Arc::new(side("ri-b.example", RI_B, public_b)));
        a.register_verifying_key(RI_B, public_b);
        b.register_verifying_key(RI_A, public_a);
        a.peer_modifiable = Arc::new(modifiable(names));
        b.peer_modifiable = Arc::new(modifiable(names));
        [(a, key_a), (b, key_b)]
    }

    const REGISTRATIONS: &str =
        "https://udm.example:7443/root/nudm-uecm/v1/imsi-001010000000001/registrations";

    /// A request of A with two clear headers and a body.
    fn request_with_headers(a: &PrinsContext) -> N32fReformattedMessage {
        let headers = [
            ("X-A", "1"),
            ("X-B", "2"),
            ("Content-Type", "application/json"),
        ]
        .map(|(n, v)| (n.to_string(), v.to_string()));
        protect_message(a, "POST", REGISTRATIONS, &headers, Some(&sample_body())).unwrap()
    }

    /// Where a header is in the clear part of a message.
    fn header_at(msg: &N32fReformattedMessage, name: &str) -> usize {
        let clear = b64url_decode(msg.reformatted_data.aad.as_ref().unwrap()).unwrap();
        let block: DataToIntegrityProtectBlock = serde_json::from_slice(&clear).unwrap();
        let mut headers = block.headers.iter();
        headers.position(|h| h.header == name).unwrap()
    }

    /// #2947: the intermediaries of both sides change what the policy permits, in the
    /// order of their entries, in a request and in its answer.
    #[test]
    fn permitted_changes_of_both_intermediaries_are_applied() {
        let [(a, key_a), (b, key_b)] =
            with_intermediaries(&[("HEADER", "x-a"), ("HEADER", "X-New")]);
        let mut msg = request_with_headers(&a);
        let path = format!("/headers/{}/value", header_at(&msg, "X-A"));
        let change =
            |value: &str| vec![serde_json::json!({"op":"replace","path":path,"value":value})];
        modify(&mut msg, &key_a, [RI_A; 2], change("from A"));
        let mut second = change("from B");
        second.push(serde_json::json!({"op":"add","path":"/headers/-",
            "value":{"header":"X-New","value":"n"}}));
        modify(&mut msg, &key_b, [RI_B; 2], second);
        let got = unprotect_message(&b, &msg).unwrap();
        assert_eq!(got.headers["X-A"], "from B");
        assert_eq!(got.headers["X-New"], "n");
        assert_eq!(got.headers["X-B"], "2");
        let body: serde_json::Value = serde_json::from_slice(&got.body.unwrap()).unwrap();
        let sent: serde_json::Value = serde_json::from_slice(&sample_body()).unwrap();
        assert_eq!(body, sent);

        // The answer has the operation of its request.
        let headers = [("X-A".to_string(), "1".to_string())];
        let mut answer =
            protect_response_message(&b, &got.message_id, 204, &headers, None).unwrap();
        let remove = serde_json::json!({"op":"remove","path":"/headers/0"});
        modify(&mut answer, &key_b, [RI_B; 2], vec![remove]);
        let call = call_of(&msg);
        let refused = unprotect_response_message(&a, &answer, &got.message_id, None);
        assert_eq!(
            refused.unwrap_err().error_type,
            N32fErrorType::PolicyMismatch
        );
        let headers = [("X-A".to_string(), "1".to_string())];
        let mut answer =
            protect_response_message(&b, &got.message_id, 204, &headers, None).unwrap();
        let remove = serde_json::json!({"op":"remove","path":"/headers/0"});
        modify(&mut answer, &key_b, [RI_B; 2], vec![remove]);
        let got = unprotect_response_message(&a, &answer, &got.message_id, call.as_ref()).unwrap();
        assert!(!got.headers.contains_key("X-A"));
    }

    /// #2947: nothing else is changed: not by another signer, not another IE, not an
    /// encrypted value, and not when the sending SEPP authorizes nobody.
    #[test]
    fn other_changes_of_intermediaries_are_refused() {
        use N32fErrorType::{
            IntegrityCheckOnModificationsFailed as Signer, ModificationsInstructionsFailed as Bad,
            PolicyMismatch as Policy,
        };
        let names = [
            ("HEADER", "X-A"),
            ("HEADER", "Authorization"),
            ("BODY", "/nssai"),
            ("BODY", "/new"),
        ];
        let [(mut a, key_a), (mut b, key_b)] = with_intermediaries(&names);
        let (key_c, public_c) = es256_keypair();
        b.register_verifying_key("node1.ri-c.example", public_c);
        let at = |name| header_at(&request_with_headers(&a), name);
        let value = |name| format!("/headers/{}/value", at(name));
        let replace = |path: &str| serde_json::json!({"op":"replace","path":path,"value":"v"});
        let add = |list: &str, value| serde_json::json!({"op":"add","path":format!("/{list}/-"),"value":value});
        let element = |path: &str, value| serde_json::json!({"iePath":path,"ieValueLocation":"BODY","value":value});
        let index = serde_json::json!({"encBlockIndex":0});
        let ri = (RI_A, &key_a);
        for (what, (node, key), operation, wanted) in [
            (
                "another operator",
                ("node1.ri-c.example", &key_c),
                replace(&value("X-A")),
                Signer,
            ),
            ("another IE", ri, replace(&value("X-B")), Policy),
            (
                "another IE, own side",
                (RI_B, &key_b),
                replace(&value("X-B")),
                Policy,
            ),
            (
                "the name of a header",
                ri,
                replace(&format!("/headers/{}/header", at("X-A"))),
                Bad,
            ),
            ("the request line", ri, replace("/requestLine/path"), Policy),
            (
                "the metadata",
                ri,
                replace("/metaData/authorizedIpxId"),
                Policy,
            ),
            (
                "an encrypted value",
                ri,
                replace("/payload/0/value"),
                Policy,
            ),
            ("a missing element", ri, replace("/headers/99/value"), Bad),
            (
                "a credential",
                ri,
                add(
                    "headers",
                    serde_json::json!({"header":"Authorization","value":"x"}),
                ),
                Policy,
            ),
            (
                "a second header",
                ri,
                add("headers", serde_json::json!({"header":"x-a","value":"x"})),
                Bad,
            ),
            (
                "a reference",
                ri,
                add("payload", element("/new", index.clone())),
                Bad,
            ),
            (
                "a reference inside",
                ri,
                add(
                    "payload",
                    element("/new", serde_json::json!([{ "a": index }])),
                ),
                Bad,
            ),
            (
                "a header in the payload",
                ri,
                add(
                    "payload",
                    serde_json::json!({"iePath":"X-A","ieValueLocation":"HEADER","value":"v"}),
                ),
                Bad,
            ),
            (
                "a cover",
                ri,
                add("payload", element("/nssai", serde_json::json!({}))),
                Bad,
            ),
            (
                "a move",
                ri,
                serde_json::json!({"op":"move","from":"/headers/0","path":format!("/headers/{}", at("X-A"))}),
                Bad,
            ),
        ] {
            let mut msg = request_with_headers(&a);
            modify(&mut msg, key, [node; 2], vec![operation]);
            let err = unprotect_message(&b, &msg).unwrap_err();
            assert_eq!(err.error_type, wanted, "{what}: {err}");
            assert_eq!(
                err.failed_modifications.is_empty(),
                what == "a credential",
                "{what}"
            );
        }

        // An element that is not there can be added in the clear, in a request.
        let mut msg = request_with_headers(&a);
        let new = add("payload", element("/new", 5.into()));
        modify(&mut msg, &key_a, [RI_A; 2], vec![new.clone()]);
        let body = unprotect_message(&b, &msg).unwrap().body.unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap()["new"],
            5
        );

        // Too many changes, and another operation of the API.
        let mut msg = request_with_headers(&a);
        modify(
            &mut msg,
            &key_a,
            [RI_A; 2],
            vec![replace(&value("X-A")); MAX_OPERATIONS + 1],
        );
        assert_eq!(unprotect_message(&b, &msg).unwrap_err().error_type, Bad);
        for (method, url) in [
            ("PUT", REGISTRATIONS.to_string()),
            ("POST", format!("{REGISTRATIONS}/more")),
        ] {
            let headers = [("X-A".to_string(), "1".to_string())];
            let mut msg = protect_message(&a, method, &url, &headers, None).unwrap();
            modify(
                &mut msg,
                &key_a,
                [RI_A; 2],
                vec![replace("/headers/0/value")],
            );
            assert_eq!(unprotect_message(&b, &msg).unwrap_err().error_type, Policy);
        }

        // Nobody is authorized: an entry without a change is still only a signature.
        let changed = vec![replace(&value("X-A"))];
        a.own_side = None;
        for (node, key) in [(RI_A, &key_a), (RI_B, &key_b)] {
            let mut msg = request_with_headers(&a);
            modify(&mut msg, key, [node; 2], changed.clone());
            assert_eq!(unprotect_message(&b, &msg).unwrap_err().error_type, Signer);
            let mut msg = request_with_headers(&a);
            modify(&mut msg, key, [node; 2], vec![]);
            unprotect_message(&b, &msg).unwrap();
        }
        let unchanged = serde_json::json!({ "identity": RI_A, "operations": null, "tag": "t" });
        let read: ModificationsBlockPayload = serde_json::from_value(unchanged).unwrap();
        assert!(read.operations.is_empty());
    }

    #[test]
    fn wrong_session_key_detected() {
        let (sender, mut receiver) = ctx_pair();
        // Give the receiver a DIFFERENT key hierarchy (different master), so
        // its request-direction session key no longer matches the sender's.
        receiver.key_material =
            crate::n32c_handler::derive_n32f_key_material(&[0x43u8; 64], "other-ctx");

        let msg = protect_message(
            &sender,
            "POST",
            "/nudm-sdm/v1/supi",
            &[],
            Some(&sample_body()),
        )
        .unwrap();
        let err = unprotect_message(&receiver, &msg).unwrap_err();
        assert_eq!(err.error_type, N32fErrorType::IntegrityCheckFailed);
    }

    #[test]
    fn unknown_context_id_rejected() {
        let (sender, mut receiver) = ctx_pair();
        receiver.local_context_id = "ctx-other-9999".to_string();

        let msg = protect_message(
            &sender,
            "POST",
            "/nudm-sdm/v1/supi",
            &[],
            Some(&sample_body()),
        )
        .unwrap();
        let err = unprotect_message(&receiver, &msg).unwrap_err();
        assert_eq!(err.error_type, N32fErrorType::ContextNotFound);
    }

    /// An ID and a method of the peer are logged only in the form they must have.
    #[test]
    fn a_malformed_id_or_method_is_not_logged() {
        for id in ["1", "0600AD1855BD6007", "deadbeef"] {
            assert_eq!(logged_id(id), id);
        }
        for id in ["", "imsi-1", "00600AD1855BD6007", "12\n", "+1"] {
            assert_eq!(logged_id(id), "malformed", "{id:?}");
        }
        assert_eq!(logged_method("post"), "POST");
        assert_eq!(logged_method("imsi-1"), "unknown");
    }

    /// So are the names of a SEPP and of a service.
    #[test]
    fn a_malformed_name_is_not_logged() {
        let longest = format!("{}org", "a.".repeat(125));
        assert_eq!(longest.len(), 253);
        for name in ["sepp.example.com", "SEPP-1.5gc.org.", &longest] {
            assert_eq!(logged_fqdn(name), name);
        }
        for name in [
            "",
            "org",
            ".org",
            "imsi-001010000000001",
            "imsi-1@example.com",
            "a..org",
            "-a.org",
            "a.org\n",
            "example.1",
            &format!("{}.org", "a".repeat(64)),
            &format!("a{longest}"),
            &format!("a.{longest}"),
        ] {
            assert_eq!(logged_fqdn(name), "malformed", "{name:?}");
        }
        for (url, service) in [
            ("/nudm-sdm/v2/imsi-1/am-data", "nudm-sdm"),
            ("https://nf.example.com/prefix/nausf-auth/v1", "nausf-auth"),
            ("/nudm-uecm?supi=imsi-1", "nudm-uecm"),
            ("/imsi-1/v1", "unknown"),
            ("/x?a=/nudm-sdm/", "unknown"),
            ("", "unknown"),
        ] {
            assert_eq!(logged_service(url), service, "{url:?}");
        }
    }

    const MULTIPART: &str = "multipart/related; boundary=b";
    /// Bytes that are not UTF-8, with a line that looks like a delimiter.
    const NGAP: &[u8] = b"\x00\xff\r\n--c\r\n\x80";

    fn typed(content_type: &str) -> Vec<(String, String)> {
        vec![("Content-Type".to_string(), content_type.to_string())]
    }

    fn part(id: &str, content_type: &str, data: &'static [u8]) -> SbiPart {
        SbiPart {
            content_id: Some(id.to_string()),
            content_type: Some(content_type.to_string()),
            data: data.into(),
        }
    }

    /// A binary part is two elements after its `contentId`, its data encrypted
    /// (TS 29.573 Table 6.2.5.2.8-1), and the target NF gets the same parts.
    #[test]
    fn a_multipart_body_has_the_form_of_ts_29_573() {
        let (sender, receiver) = ctx_pair();
        let json = r#"{"a":1,"n1":{"contentId":"one"},"other":[{"n2":{"contentId":"two"}}],"z":{"contentId":"one"}}"#;
        let parts = [
            part("<one>", "application/vnd.3gpp.5gnas", b"nas"),
            part("two", "application/vnd.3gpp.ngap", NGAP),
        ];
        let body = multipart::encode(Some(json), &parts, "b");
        let msg = protect_message(
            &sender,
            "POST",
            "/nsmf-pdusession/v1/pdu-sessions",
            &typed(MULTIPART),
            Some(&body),
        )
        .unwrap();

        let aad = b64url_decode(msg.reformatted_data.aad.as_ref().unwrap()).unwrap();
        let block: serde_json::Value = serde_json::from_slice(&aad).unwrap();
        let got: Vec<(&str, &str, &serde_json::Value)> = block["payload"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| {
                (
                    e["iePath"].as_str().unwrap(),
                    e["ieValueLocation"].as_str().unwrap(),
                    &e["value"],
                )
            })
            .collect();
        let nas = serde_json::json!("application/vnd.3gpp.5gnas");
        let ngap = serde_json::json!("application/vnd.3gpp.ngap");
        let index = |i: usize| serde_json::json!({ "encBlockIndex": i });
        assert_eq!(
            got,
            [
                ("/a", "BODY", &index(0)),
                ("/n1/contentId", "BODY", &index(1)),
                ("/n1/contenttype", "MULTIPART_BINARY", &nas),
                ("/n1/data", "MULTIPART_BINARY", &index(4)),
                ("/other", "BODY", &index(2)),
                ("/other/0/n2/contenttype", "MULTIPART_BINARY", &ngap),
                ("/other/0/n2/data", "MULTIPART_BINARY", &index(5)),
                ("/z/contentId", "BODY", &index(3)),
                ("/z/contenttype", "MULTIPART_BINARY", &nas),
                ("/z/data", "MULTIPART_BINARY", &index(6)),
            ]
        );

        let rec = unprotect_message(&receiver, &msg).unwrap();
        let content_type = content_type(&rec.headers).unwrap();
        assert_eq!(rec.headers.len(), 1, "one Content-Type");
        let got = multipart::decode(content_type, &rec.body.unwrap()).unwrap();
        assert_eq!(got.json.as_deref(), Some(json));
        let got: Vec<_> = got
            .parts
            .iter()
            .map(|p| {
                (
                    p.content_id.as_deref(),
                    p.content_type.as_deref(),
                    &p.data[..],
                )
            })
            .collect();
        assert_eq!(
            got,
            [
                (Some("one"), nas.as_str(), &b"nas"[..]),
                (Some("two"), ngap.as_str(), NGAP),
            ]
        );
    }

    /// A multipart body with no binary part stays one.
    #[test]
    fn a_multipart_body_of_only_json_crosses() {
        let (sender, receiver) = ctx_pair();
        let body = multipart::encode(Some("{}"), &[], "b");
        let msg = protect_message(&sender, "POST", "/x", &typed(MULTIPART), Some(&body)).unwrap();
        let rec = unprotect_message(&receiver, &msg).unwrap();
        let content_type = content_type(&rec.headers).unwrap();
        let got = multipart::decode(content_type, &rec.body.unwrap()).unwrap();
        assert_eq!((got.json.as_deref(), got.parts.len()), (Some("{}"), 0));
    }

    /// What has no form in a PRINS message is refused, not sent in part.
    #[test]
    fn a_multipart_body_without_a_form_in_prins_is_refused() {
        let (sender, _) = ctx_pair();
        let json = r#"{"n2":{"contentId":"two"}}"#;
        let two = || part("two", "application/vnd.3gpp.ngap", NGAP);
        let encode = |json, parts: &[SbiPart]| multipart::encode(json, parts, "b");
        let mut no_id = two();
        no_id.content_id = None;
        let raw = |head: &str| {
            format!("--b\r\nContent-Type: application/json\r\n\r\n{json}\r\n--b\r\n{head}\r\n\r\nx\r\n--b--\r\n").into_bytes()
        };
        for (what, content_type, body) in [
            ("no reference", MULTIPART, encode(Some("{}"), &[two()])),
            (
                "one without a reference",
                MULTIPART,
                encode(Some(json), &[two(), part("three", "a/b", b"x")]),
            ),
            (
                "no Content-Id",
                MULTIPART,
                encode(Some(json), &[two(), no_id]),
            ),
            ("no Content-Type", MULTIPART, raw("Content-Id: two")),
            (
                "same Content-Id",
                MULTIPART,
                encode(Some(json), &[two(), two()]),
            ),
            ("no JSON part", MULTIPART, encode(None, &[two()])),
            ("invalid JSON", MULTIPART, encode(Some("{"), &[two()])),
            (
                "no boundary",
                "multipart/related",
                encode(Some(json), &[two()]),
            ),
            (
                "another multipart type",
                "Multipart/Form-Data; boundary=b",
                encode(Some(json), &[two()]),
            ),
        ] {
            for refused in [
                protect_message(&sender, "POST", "/x", &typed(content_type), Some(&body)),
                protect_response_message(&sender, "00ab", 200, &typed(content_type), Some(&body)),
            ] {
                assert!(
                    matches!(refused, Err(JoseError::UnsupportedBody(_))),
                    "{what}: {refused:?}"
                );
            }
        }
    }

    /// A message of the peer whose payload is `payload`.
    fn with_payload(
        ctx: &PrinsContext,
        content_type: &str,
        payload: serde_json::Value,
    ) -> N32fReformattedMessage {
        let encrypted = vec![serde_json::json!("AP8="), serde_json::json!(5)];
        with_encrypted(ctx, content_type, payload, Vec::new(), encrypted)
    }

    /// [`with_payload`] with these headers more and these encrypted values.
    fn with_encrypted(
        ctx: &PrinsContext,
        content_type: &str,
        payload: serde_json::Value,
        headers: Vec<HttpHeader>,
        encrypted: Vec<serde_json::Value>,
    ) -> N32fReformattedMessage {
        let msg = protect_message(ctx, "POST", "/x", &typed(content_type), None).unwrap();
        let aad = b64url_decode(msg.reformatted_data.aad.as_ref().unwrap()).unwrap();
        let mut block: DataToIntegrityProtectBlock = serde_json::from_slice(&aad).unwrap();
        block.payload = serde_json::from_value(payload).unwrap();
        block.headers.extend(headers);
        let cipher = DataToIntegrityProtectAndCipherBlock {
            data_to_encrypt: encrypted,
        };
        seal(ctx, N32fDirection::Request, &block, &cipher).unwrap()
    }

    /// How often a value of a quarter of the limit fits.
    const FITS: usize = 3;

    /// A multipart body with one part that has more than a quarter of the limit
    /// in base64, that `references` attributes name.
    fn one_part(references: usize) -> Vec<u8> {
        let json: serde_json::Map<_, _> = (0..references)
            .map(|i| (format!("a{i}"), serde_json::json!({ "contentId": "one" })))
            .collect();
        let part = SbiPart {
            data: vec![0xff; DEFAULT_MAX_REQUEST_BODY_SIZE / 5].into(),
            ..part("one", "a/b", b"")
        };
        let json = serde_json::Value::Object(json).to_string();
        multipart::encode(Some(&json), &[part], "b")
    }

    /// The parts of a message are limited by what is written, once for each
    /// attribute that refers to a part.
    #[test]
    fn a_part_that_many_attributes_name_is_not_sent() {
        let (sender, receiver) = ctx_pair();
        let headers = typed(MULTIPART);
        let fits = one_part(FITS);
        let msg = protect_message(&sender, "POST", "/x", &headers, Some(&fits)).unwrap();
        let rec = unprotect_message(&receiver, &msg).unwrap();
        let got = multipart::decode(content_type(&rec.headers).unwrap(), &rec.body.unwrap());
        assert_eq!(got.unwrap().parts.len(), 1);

        let many = one_part(FITS + 1);
        assert!(many.len() < DEFAULT_MAX_REQUEST_BODY_SIZE / 4);
        for refused in [
            protect_message(&sender, "POST", "/x", &headers, Some(&many)),
            protect_response_message(&sender, "00ab", 200, &headers, Some(&many)),
        ] {
            assert!(
                matches!(refused, Err(JoseError::UnsupportedBody(t)) if t.contains("too large")),
                "{refused:?}"
            );
        }
    }

    /// The limit of the receiving SEPP, for every place that can refer to an
    /// encrypted value: a part, an attribute of the body and a header.
    #[test]
    fn an_encrypted_value_that_many_elements_name_is_refused() {
        let (sender, receiver) = ctx_pair();
        let index = || serde_json::json!({ "encBlockIndex": 0 });
        let element = |path: String, location: &str, value: serde_json::Value| serde_json::json!({ "iePath": path, "ieValueLocation": location, "value": value });
        let block = "AAAA".repeat(DEFAULT_MAX_REQUEST_BODY_SIZE / 16 + 1);
        for (what, content_type) in [
            ("parts", MULTIPART),
            ("body", "application/json"),
            ("headers", "application/json"),
        ] {
            let message = |count: usize| {
                let mut payload = Vec::new();
                let mut headers = Vec::new();
                for i in 0..count {
                    match what {
                        "parts" => payload.extend([
                            element(format!("/a{i}/contentId"), "BODY", "one".into()),
                            element(
                                format!("/a{i}/contenttype"),
                                "MULTIPART_BINARY",
                                "a/b".into(),
                            ),
                            element(format!("/a{i}/data"), "MULTIPART_BINARY", index()),
                        ]),
                        "body" => payload.push(element(format!("/a{i}"), "BODY", index())),
                        _ => headers.push(HttpHeader {
                            header: format!("x-{i}"),
                            value: EncodedHttpHeaderValue::Encrypted { enc_block_index: 0 },
                        }),
                    }
                }
                let encrypted = vec![serde_json::json!(block)];
                let payload = payload.into();
                with_encrypted(&sender, content_type, payload, headers, encrypted)
            };
            let fits = unprotect_message(&receiver, &message(FITS));
            assert!(fits.is_ok(), "{what}: {:?}", fits.err());
            let error = unprotect_message(&receiver, &message(FITS + 1)).expect_err(what);
            assert_eq!(
                error.error_type,
                N32fErrorType::MessageReconstructionFailed,
                "{what}"
            );
            assert!(error.detail.contains("too large"), "{what}: {error}");
        }
    }

    /// A payload that gives no whole body is MESSAGE_RECONSTRUCTION_FAILED. The
    /// peer may leave the data of a part in the clear (Table 6.2.5.2.8-1 NOTE 1).
    #[test]
    fn a_payload_without_a_whole_body_is_refused() {
        let (sender, receiver) = ctx_pair();
        let body = |path: &str, value: serde_json::Value| serde_json::json!({ "iePath": path, "ieValueLocation": "BODY", "value": value });
        let binary = |path: &str, value: serde_json::Value| serde_json::json!({ "iePath": path, "ieValueLocation": "MULTIPART_BINARY", "value": value });
        let id = || body("/n2/contentId", serde_json::json!("two"));
        let kind = || binary("/n2/contenttype", serde_json::json!("a/b"));
        let data = || binary("/n2/data", serde_json::json!("AP8="));
        let index = |i: i64| serde_json::json!({ "encBlockIndex": i });

        for data in [data(), binary("/n2/data", index(0))] {
            let msg = with_payload(&sender, MULTIPART, serde_json::json!([id(), kind(), data]));
            let rec = unprotect_message(&receiver, &msg).unwrap();
            let content_type = content_type(&rec.headers).unwrap();
            let got = multipart::decode(content_type, &rec.body.unwrap()).unwrap();
            assert_eq!(&got.parts[0].data[..], b"\x00\xff");
        }

        let clash = body("/z/contentId", serde_json::json!("two"));
        for (what, content_type, payload) in [
            ("no data", MULTIPART, vec![id(), kind()]),
            ("no content type", MULTIPART, vec![id(), data()]),
            (
                "no contentId",
                MULTIPART,
                vec![body("/a", index(0)), kind(), data()],
            ),
            ("no JSON", MULTIPART, vec![kind(), data()]),
            ("data twice", MULTIPART, vec![id(), kind(), data(), data()]),
            (
                "one Content-ID for two parts",
                MULTIPART,
                vec![
                    id(),
                    kind(),
                    data(),
                    clash,
                    binary("/z/contenttype", serde_json::json!("a/b")),
                    binary("/z/data", serde_json::json!("AAAA")),
                ],
            ),
            (
                "a value that is not a string",
                MULTIPART,
                vec![id(), kind(), binary("/n2/data", index(1))],
            ),
            (
                "an index out of range",
                MULTIPART,
                vec![id(), kind(), binary("/n2/data", index(2))],
            ),
            (
                "a negative index",
                MULTIPART,
                vec![id(), kind(), binary("/n2/data", index(-1))],
            ),
            (
                "not base64",
                MULTIPART,
                vec![id(), kind(), binary("/n2/data", serde_json::json!("%"))],
            ),
            (
                "another path",
                MULTIPART,
                vec![
                    id(),
                    kind(),
                    data(),
                    binary("/n2/x", serde_json::json!("a")),
                ],
            ),
            (
                "a line break in the content type",
                MULTIPART,
                vec![
                    id(),
                    binary("/n2/contenttype", serde_json::json!("a/b\r\nX: y")),
                    data(),
                ],
            ),
            (
                "a line break in the contentId",
                MULTIPART,
                vec![
                    body("/n2/contentId", serde_json::json!("two\r\nX: y")),
                    kind(),
                    data(),
                ],
            ),
            (
                "parts of a JSON body",
                "application/json",
                vec![id(), kind(), data()],
            ),
            (
                "a multipart body in one element",
                MULTIPART,
                vec![binary("", index(0))],
            ),
            (
                "a JSON body in one element",
                "application/problem+json; charset=utf-8",
                vec![binary("", index(0))],
            ),
            (
                "one element that is not a string",
                "a/b",
                vec![binary("", index(1))],
            ),
        ] {
            let msg = with_payload(&sender, content_type, serde_json::json!(payload));
            let error = unprotect_message(&receiver, &msg).expect_err(what);
            assert_eq!(
                error.error_type,
                N32fErrorType::MessageReconstructionFailed,
                "{what}: {error}"
            );
        }
    }

    #[test]
    fn non_json_body_roundtrip() {
        let (sender, receiver) = ctx_pair();
        let raw = b"\x00\x01binary payload\xff";
        let msg =
            protect_message(&sender, "PUT", "/nsmf-pdusession/v1/sm", &[], Some(raw)).unwrap();
        let rec = unprotect_message(&receiver, &msg).unwrap();
        assert_eq!(rec.body.unwrap(), raw);
    }

    /// #2948: every value of Table 6.1.5.3.7-1 is read and written as it is there, and
    /// one that the table does not have is kept.
    #[test]
    fn every_error_type_round_trips() {
        for (text, known) in [
            ("INTEGRITY_CHECK_FAILED", true),
            ("INTEGRITY_CHECK_ON_MODIFICATIONS_FAILED", true),
            ("MODIFICATIONS_INSTRUCTIONS_FAILED", true),
            ("DECIPHERING_FAILED", true),
            ("MESSAGE_RECONSTRUCTION_FAILED", true),
            ("CONTEXT_NOT_FOUND", true),
            ("INTEGRITY_KEY_EXPIRED", true),
            ("ENCRYPTION_KEY_EXPIRED", true),
            ("POLICY_MISMATCH", true),
            ("NETWORK_MAINTENANCE", true),
            ("INSUFFICIENT_RESOURCES", true),
            ("NO_CONNECTION_DUE_TO_CONTRACT", true),
            ("IDLE_N32F_CONNECTION", true),
            ("SWITCHING_TO_ANOTHER_RI", true),
            ("NO_CONNECTION_DUE_TO_CONNECTIVITY", true),
            ("OF_A_LATER_RELEASE", false),
            ("imsi-001010000000001", false),
        ] {
            let read: N32fErrorType = serde_json::from_value(text.into()).unwrap();
            assert_eq!(!matches!(read, N32fErrorType::Other(_)), known, "{text}");
            assert_eq!(serde_json::to_value(&read).unwrap(), text);
            let logged = logged_value(&read);
            assert_eq!(logged == text, !text.contains('-'), "{logged}");
        }
        for text in [
            "INVALID_JSON_POINTER",
            "INVALID_INDEX_TO_ENCRYPTED_BLOCK",
            "INVALID_HTTP_HEADER",
        ] {
            let read: FailureReason = serde_json::from_value(text.into()).unwrap();
            assert!(!matches!(read, FailureReason::Other(_)), "{text}");
            assert_eq!(serde_json::to_value(&read).unwrap(), text);
        }
    }

    /// #2948: `errorDetailsList` is in the report of a failed reconstruction only, with
    /// the attribute and the reason, both mandatory (TS 29.573 Table 6.1.5.2.13-1).
    #[test]
    fn the_report_of_a_failed_reconstruction_names_the_attribute() {
        let (sender, receiver) = ctx_pair();
        let element = |path: &str, location: &str, value| serde_json::json!([{ "iePath": path, "ieValueLocation": location, "value": value }]);
        let index = |i| serde_json::json!({ "encBlockIndex": i });
        let header = |name: &str, i| HttpHeader {
            header: name.to_string(),
            value: EncodedHttpHeaderValue::Encrypted { enc_block_index: i },
        };
        let none = || serde_json::json!([]);
        for (payload, headers, wanted) in [
            (
                element("a", "BODY", index(0)),
                vec![],
                ("a", "INVALID_JSON_POINTER"),
            ),
            (
                element("/a/b", "MULTIPART_BINARY", index(0)),
                vec![],
                ("/a/b", "INVALID_JSON_POINTER"),
            ),
            (
                element("/a/b", "BODY", index(9)),
                vec![],
                ("/a/b", "INVALID_INDEX_TO_ENCRYPTED_BLOCK"),
            ),
            (
                none(),
                vec![header("X-A", 9)],
                ("X-A", "INVALID_INDEX_TO_ENCRYPTED_BLOCK"),
            ),
            (
                none(),
                vec![header("X A", 0)],
                ("X A", "INVALID_HTTP_HEADER"),
            ),
            (
                none(),
                vec![header(":path", 0)],
                (":path", "INVALID_HTTP_HEADER"),
            ),
        ] {
            let encrypted = vec![serde_json::json!("v")];
            let msg = with_encrypted(&sender, "application/json", payload, headers, encrypted);
            let error = unprotect_message(&receiver, &msg).unwrap_err();
            assert!(
                !error.detail.contains(wanted.0) || wanted.0 == "a",
                "{error}"
            );
            let report =
                serde_json::to_value(error.to_error_info(Some("00ab00ab00ab00ab"))).unwrap();
            let mut report = report.as_object().unwrap().clone();
            assert!(report.remove("n32fMessageId").unwrap().is_string());
            let expected = serde_json::json!({
                "n32fErrorType": "MESSAGE_RECONSTRUCTION_FAILED",
                "n32fContextId": "00ab00ab00ab00ab",
                "errorDetailsList": [{ "attribute": wanted.0, "msgReconstructFailReason": wanted.1 }],
            });
            assert_eq!(serde_json::Value::from(report), expected);
        }
    }

    /// The report of another failure has no `errorDetailsList`, and each entry of
    /// `failedModificationList` has one of the two types of Table 6.1.5.2.12-1.
    #[test]
    fn the_report_of_a_refused_modification_names_the_intermediary() {
        for (error_type, wanted) in [
            (
                N32fErrorType::IntegrityCheckOnModificationsFailed,
                "INTEGRITY_CHECK_ON_MODIFICATIONS_FAILED",
            ),
            (
                N32fErrorType::PolicyMismatch,
                "MODIFICATIONS_INSTRUCTIONS_FAILED",
            ),
        ] {
            let mut err = N32fUnprotectError::new(error_type, Some("7".into()), "a text");
            err.failed_modifications = vec!["ri-a.example.com".into()];
            let info = err.to_error_info(None);
            let json = serde_json::to_value(&info).unwrap();
            let list =
                serde_json::json!([{ "ipxId": "ri-a.example.com", "n32fErrorType": wanted }]);
            assert_eq!(json["failedModificationList"], list);
            assert!(json.get("errorDetailsList").is_none(), "{json}");
            assert_eq!(serde_json::from_value::<N32fErrorInfo>(json).unwrap(), info);
        }
        // An older peer SEPP leaves `attribute` out.
        let old = serde_json::json!({
            "n32fMessageId": "7",
            "n32fErrorType": "UNAVAILABLE_PRINS_CONTEXT",
            "errorDetailsList": [{ "msgReconstructFailReason": "a text" }],
        });
        assert!(serde_json::from_value::<N32fErrorInfo>(old).is_ok());
    }

    /// Cross-stack: two SEPP contexts with MIRRORED roles (initiator/parallel
    /// vs responder/reverse) sharing one key hierarchy encrypt->decrypt a
    /// message successfully, and the four session keys are per-direction
    /// distinct (TS 33.501 §13.2.4.4.1).
    #[test]
    fn cross_stack_mirrored_roles_roundtrip_distinct_keys() {
        let (sender, receiver) = ctx_pair();
        assert_eq!(sender.role, N32fRole::Initiator);
        assert_eq!(receiver.role, N32fRole::Responder);

        // Encrypt with the initiator's (parallel) request key; the responder
        // decrypts by selecting the peer's (initiator/parallel) request key.
        let msg = protect_message(
            &sender,
            "POST",
            "/nudm-sdm/v1/supi",
            &[],
            Some(&sample_body()),
        )
        .unwrap();
        let rec = unprotect_message(&receiver, &msg).unwrap();
        let body: serde_json::Value = serde_json::from_slice(&rec.body.unwrap()).unwrap();
        assert_eq!(body["supi"], "imsi-001010000000001");

        // The protect key the initiator used == the unprotect key the
        // responder used for that message.
        assert_eq!(
            sender.protect_key(N32fDirection::Request).0,
            receiver.unprotect_key(N32fDirection::Request).0
        );

        // The four session keys are pairwise distinct per (role, direction).
        let km = &sender.key_material;
        assert_ne!(km.parallel_req.0, km.reverse_req.0);
        assert_ne!(km.parallel_req.0, km.parallel_resp.0);
        assert_ne!(km.reverse_req.0, km.reverse_resp.0);
        assert_ne!(km.parallel_resp.0, km.reverse_resp.0);

        // Per-direction key separation: the initiator's request key (parallel)
        // differs from the responder's request key (reverse).
        assert_ne!(
            sender.protect_key(N32fDirection::Request).0,
            receiver.protect_key(N32fDirection::Request).0
        );
    }

    // ------------------------------------------------------------------
    // sepp-03: RequestLine (method/scheme/authority/path/protocolVersion)
    // ------------------------------------------------------------------

    /// A GET-with-query protects then unprotects back to the identical
    /// method+URL; the serialized RequestLine carries scheme/authority/path/
    /// protocolVersion:"2" and no `url`/"HTTP/2".
    #[test]
    fn request_line_roundtrips_get_with_query() {
        let (sender, receiver) = ctx_pair();
        let url = "/nnrf-disc/v1/nf-instances?target-nf-type=AMF&limit=10";

        let msg = protect_message(&sender, "GET", url, &[], None).unwrap();

        // The reformatted RequestLine is spec-shaped, not the legacy url/proto.
        let aad = b64url_decode(msg.reformatted_data.aad.as_ref().unwrap()).unwrap();
        let aad_str = String::from_utf8(aad).unwrap();
        assert!(aad_str.contains("\"scheme\""));
        assert!(aad_str.contains("\"authority\""));
        assert!(aad_str.contains("\"path\":\"/nnrf-disc/v1/nf-instances\""));
        assert!(aad_str.contains("\"protocolVersion\":\"2\""));
        let query = r#"target-nf-type={"encBlockIndex":0}&limit={"encBlockIndex":1}"#;
        let line = clear_part(&msg).request_line.unwrap();
        assert_eq!(line.query_fragment.as_deref(), Some(query));
        assert!(aad_str.contains("\"pathQueryProtectInd\":[\"URI_PARAM\"]"));
        assert!(!aad_str.contains("\"url\""));
        assert!(!aad_str.contains("HTTP/2"));

        let rec = unprotect_message(&receiver, &msg).unwrap();
        assert_eq!(rec.method, "GET");
        assert_eq!(rec.url, url, "URL must round-trip identically");
    }

    /// An absolute SBI URL round-trips through scheme/authority/path/query.
    #[test]
    fn request_line_roundtrips_absolute_url() {
        let (sender, receiver) = ctx_pair();
        let url = "https://nrf.example.com:8443/nnrf-disc/v1/nf-instances?nf-type=UDM";
        let msg = protect_message(&sender, "GET", url, &[], None).unwrap();
        let aad = b64url_decode(msg.reformatted_data.aad.as_ref().unwrap()).unwrap();
        let aad_str = String::from_utf8(aad).unwrap();
        assert!(aad_str.contains("\"scheme\":\"https\""));
        assert!(aad_str.contains("\"authority\":\"nrf.example.com:8443\""));
        let rec = unprotect_message(&receiver, &msg).unwrap();
        assert_eq!(rec.url, url);
    }

    // ------------------------------------------------------------------
    // sepp-04: HttpPayload RFC 6901 leaf pointers + IeLocation enum
    // ------------------------------------------------------------------

    /// A nested body protects to the leaf pointers `/a/supi` and `/x`, and
    /// unprotects byte-identically.
    #[test]
    fn nested_body_flattens_to_leaf_pointers_and_roundtrips() {
        let (sender, receiver) = ctx_pair();
        let body = serde_json::json!({ "a": { "supi": "imsi-1" }, "x": 1 });
        let body_bytes = serde_json::to_vec(&body).unwrap();
        let msg = protect_message(&sender, "POST", "/myapi/v1/r", &[], Some(&body_bytes)).unwrap();

        // AAD payload carries leaf pointers; the encrypted leaf is an
        // encBlockIndex ref and the SUPI value is absent from cleartext.
        let aad = b64url_decode(msg.reformatted_data.aad.as_ref().unwrap()).unwrap();
        let block: DataToIntegrityProtectBlock = serde_json::from_slice(&aad).unwrap();
        let enc = block
            .payload
            .iter()
            .find(|e| e.ie_path == "/a/supi")
            .expect("/a/supi leaf present");
        assert_eq!(enc.ie_value_location, IeLocation::Body);
        assert!(enc.value.get("encBlockIndex").is_some());
        let clear = block
            .payload
            .iter()
            .find(|e| e.ie_path == "/x")
            .expect("/x leaf present");
        assert!(clear.value.get("encBlockIndex").is_some());
        let aad_str = String::from_utf8(aad).unwrap();
        assert!(!aad_str.contains("imsi-1"), "SUPI must not be in cleartext");

        // Byte-identical reconstruction.
        let rec = unprotect_message(&receiver, &msg).unwrap();
        assert_eq!(rec.body.unwrap(), body_bytes);
    }

    /// A malformed (non-RFC-6901) iePath in an authenticated payload is
    /// rejected on unprotect with an INVALID_JSON_POINTER-style error.
    #[test]
    fn malformed_json_pointer_rejected_on_unprotect() {
        let (sender, receiver) = ctx_pair();
        // Hand-build a message whose AAD carries a malformed iePath, sealed
        // under the real session key (so it survives the AEAD check and
        // reaches reconstruction).
        let integrity_block = DataToIntegrityProtectBlock {
            meta_data: N32fMetaData {
                n32f_context_id: sender.peer_context_id.clone(),
                message_id: "deadbeefdeadbeef".to_string(),
                authorized_ipx_id: AUTHORIZED_IPX_ID_NONE.to_string(),
                sender_plmn_id: None,
            },
            request_line: Some(build_request_line("POST", "/nudm-sdm/v1/supi")),
            status_line: None,
            headers: vec![],
            payload: vec![N32fPayloadElement {
                ie_path: "not-a-pointer".to_string(),
                ie_value_location: IeLocation::Body,
                value: serde_json::json!(1),
            }],
        };
        let aad = serde_json::to_vec(&integrity_block).unwrap();
        let cipher = DataToIntegrityProtectAndCipherBlock::default();
        let plaintext = serde_json::to_vec(&cipher).unwrap();
        let (key, salt) = sender.protect_key(N32fDirection::Request);
        let jwe = jose::jwe_encrypt_with_iv_salt(
            key,
            sender.jwe_enc,
            salt,
            0,
            &plaintext,
            Some(&aad),
            Some(&sender.kid),
        )
        .unwrap();
        let msg = N32fReformattedMessage {
            reformatted_data: jwe,
            modifications_block: Vec::new(),
        };

        let err = unprotect_message(&receiver, &msg).unwrap_err();
        assert_eq!(err.error_type, N32fErrorType::MessageReconstructionFailed);
        assert!(
            err.detail.contains("INVALID_JSON_POINTER"),
            "got: {}",
            err.detail
        );
    }

    /// `set_at_json_pointer` creates intermediates, replaces whole-document on
    /// empty pointer, and rejects a malformed pointer.
    #[test]
    fn set_at_json_pointer_behaviour() {
        let mut root = serde_json::Value::Null;
        set_at_json_pointer(&mut root, "/a/b", serde_json::json!(7)).unwrap();
        assert_eq!(root, serde_json::json!({ "a": { "b": 7 } }));

        let mut whole = serde_json::json!({ "x": 1 });
        set_at_json_pointer(&mut whole, "", serde_json::json!("scalar")).unwrap();
        assert_eq!(whole, serde_json::json!("scalar"));

        let mut bad = serde_json::Value::Null;
        assert!(set_at_json_pointer(&mut bad, "no-slash", serde_json::json!(1)).is_err());
    }

    // ------------------------------------------------------------------
    // sepp-02: nonce = IV salt || SEQ + receive-side replay window
    // ------------------------------------------------------------------

    /// Two messages under the same context+direction get SEQ 0 then 1 (same IV
    /// salt, incrementing SEQ), so the JWE nonces differ.
    #[test]
    fn protect_increments_seq_per_message() {
        let (sender, _receiver) = ctx_pair();
        let m0 = protect_message(
            &sender,
            "POST",
            "/nudm-sdm/v1/supi",
            &[],
            Some(&sample_body()),
        )
        .unwrap();
        let m1 = protect_message(
            &sender,
            "POST",
            "/nudm-sdm/v1/supi",
            &[],
            Some(&sample_body()),
        )
        .unwrap();
        let (s0, seq0) = jose::jwe_iv_salt_and_seq(&m0.reformatted_data).unwrap();
        let (s1, seq1) = jose::jwe_iv_salt_and_seq(&m1.reformatted_data).unwrap();
        assert_eq!(s0, s1, "same IV salt for the same (role, direction)");
        assert_eq!(seq0, 0, "SEQ starts at 0");
        assert_eq!(seq1, 1, "SEQ increments per encryption");
    }

    /// A replayed N32-f message (received twice) is rejected with
    /// IntegrityCheckFailed on the second receive (anti-replay window).
    #[test]
    fn replayed_message_rejected() {
        let (sender, receiver) = ctx_pair();
        let msg = protect_message(
            &sender,
            "POST",
            "/nudm-sdm/v1/supi",
            &[],
            Some(&sample_body()),
        )
        .unwrap();
        // First receive succeeds and commits the SEQ.
        assert!(unprotect_message(&receiver, &msg).is_ok());
        // Replay of the identical message is rejected.
        let err = unprotect_message(&receiver, &msg).unwrap_err();
        assert_eq!(err.error_type, N32fErrorType::IntegrityCheckFailed);
        assert!(err.detail.contains("replay"), "got: {}", err.detail);
    }

    // ------------------------------------------------------------------
    // sepp-06: HttpHeader field `header` + EncodedHttpHeaderValue
    // ------------------------------------------------------------------

    /// Header JSON uses key `header`; a value routed to the encrypted block
    /// serializes as `{ "encBlockIndex": i }`.
    #[test]
    fn http_header_serialization_uses_header_key_and_encoded_value() {
        let plain = HttpHeader {
            header: "content-type".to_string(),
            value: EncodedHttpHeaderValue::Plain("application/json".to_string()),
        };
        let j = serde_json::to_value(&plain).unwrap();
        assert!(j.get("header").is_some(), "field key must be `header`");
        assert_eq!(j["header"], "content-type");
        assert_eq!(j["value"], "application/json");

        let enc = HttpHeader {
            header: "authorization".to_string(),
            value: EncodedHttpHeaderValue::Encrypted { enc_block_index: 2 },
        };
        let je = serde_json::to_value(&enc).unwrap();
        assert_eq!(je["value"], serde_json::json!({ "encBlockIndex": 2 }));
    }

    /// A header round-trips, and the reformatted AAD uses the `header` key
    /// (not `name`).
    #[test]
    fn header_roundtrips_and_aad_uses_header_key() {
        let (sender, receiver) = ctx_pair();
        let headers = vec![("x-custom".to_string(), "v1".to_string())];
        let msg = protect_message(&sender, "GET", "/nnrf-disc/v1/x", &headers, None).unwrap();
        let aad = b64url_decode(msg.reformatted_data.aad.as_ref().unwrap()).unwrap();
        let aad_str = String::from_utf8(aad).unwrap();
        assert!(aad_str.contains("\"header\":\"x-custom\""));
        assert!(!aad_str.contains("\"name\":\"x-custom\""));
        let rec = unprotect_message(&receiver, &msg).unwrap();
        assert_eq!(rec.headers.get("x-custom").unwrap(), "v1");
    }

    /// An encrypted header value (`{encBlockIndex}`) is resolved from the
    /// cipher block on unprotect (sepp-06 reconstruction path).
    #[test]
    fn encrypted_header_value_resolved_on_unprotect() {
        let (sender, receiver) = ctx_pair();
        let mut cipher = DataToIntegrityProtectAndCipherBlock::default();
        cipher
            .data_to_encrypt
            .push(serde_json::json!("Bearer secret-token"));
        let integrity_block = DataToIntegrityProtectBlock {
            meta_data: N32fMetaData {
                n32f_context_id: sender.peer_context_id.clone(),
                message_id: "feedface".to_string(),
                authorized_ipx_id: AUTHORIZED_IPX_ID_NONE.to_string(),
                sender_plmn_id: None,
            },
            request_line: Some(build_request_line("GET", "/nudm-sdm/v1/supi")),
            status_line: None,
            headers: vec![HttpHeader {
                header: "authorization".to_string(),
                value: EncodedHttpHeaderValue::Encrypted { enc_block_index: 0 },
            }],
            payload: vec![],
        };
        let aad = serde_json::to_vec(&integrity_block).unwrap();
        let plaintext = serde_json::to_vec(&cipher).unwrap();
        let (key, salt) = sender.protect_key(N32fDirection::Request);
        let jwe = jose::jwe_encrypt_with_iv_salt(
            key,
            sender.jwe_enc,
            salt,
            0,
            &plaintext,
            Some(&aad),
            Some(&sender.kid),
        )
        .unwrap();
        let msg = N32fReformattedMessage {
            reformatted_data: jwe,
            modifications_block: Vec::new(),
        };
        let rec = unprotect_message(&receiver, &msg).unwrap();
        assert_eq!(
            rec.headers.get("authorization").unwrap(),
            "Bearer secret-token"
        );
    }

    // ------------------------------------------------------------------
    // sepp-07: MetaData.authorizedIpxId always serialized, default "NULL"
    // ------------------------------------------------------------------
    #[test]
    fn metadata_authorized_ipx_id_defaults_to_null_and_roundtrips() {
        let (sender, receiver) = ctx_pair();
        let msg = protect_message(
            &sender,
            "POST",
            "/nudm-sdm/v1/supi",
            &[],
            Some(&sample_body()),
        )
        .unwrap();
        let aad = b64url_decode(msg.reformatted_data.aad.as_ref().unwrap()).unwrap();
        let block: DataToIntegrityProtectBlock = serde_json::from_slice(&aad).unwrap();
        assert_eq!(block.meta_data.authorized_ipx_id, "NULL");
        let aad_str = String::from_utf8(aad).unwrap();
        assert!(
            aad_str.contains("\"authorizedIpxId\":\"NULL\""),
            "authorizedIpxId must always be serialized as NULL"
        );
        assert!(unprotect_message(&receiver, &msg).is_ok());
    }

    // ------------------------------------------------------------------
    // sepp-08: modificationsBlock tag binds to the JWE Authentication Tag
    // ------------------------------------------------------------------
    #[test]
    fn modifications_entries_bind_to_jwe_tag_not_chain() {
        let (sender, mut receiver) = ctx_pair();
        let (ipx_sk, ipx_vk) = es256_keypair();
        let ipx_id = "ipx-bind.example.com";
        receiver.register_verifying_key(ipx_id, ipx_vk);

        // A 2nd entry whose tag is the JWE tag (NOT the prior signature) passes.
        let mut msg = protect_message(
            &sender,
            "POST",
            "/nudm-sdm/v1/supi",
            &[],
            Some(&sample_body()),
        )
        .unwrap();
        let patch = ModificationsBlockPayload {
            identity: ipx_id.to_string(),
            operations: vec![],
            tag: msg.reformatted_data.tag.clone(),
        };
        let jws = jose::jws_sign_es256(&ipx_sk, &serde_json::to_vec(&patch).unwrap(), Some(ipx_id))
            .unwrap();
        msg.modifications_block.push(jws);
        unprotect_message(&receiver, &msg).unwrap();

        // An entry carrying a WRONG tag is rejected.
        let mut msg2 = protect_message(
            &sender,
            "POST",
            "/nudm-sdm/v1/supi",
            &[],
            Some(&sample_body()),
        )
        .unwrap();
        let bad = ModificationsBlockPayload {
            identity: ipx_id.to_string(),
            operations: vec![],
            tag: "not-the-jwe-tag".to_string(),
        };
        let jws_bad =
            jose::jws_sign_es256(&ipx_sk, &serde_json::to_vec(&bad).unwrap(), Some(ipx_id))
                .unwrap();
        msg2.modifications_block.push(jws_bad);
        let err = unprotect_message(&receiver, &msg2).unwrap_err();
        assert_eq!(
            err.error_type,
            N32fErrorType::IntegrityCheckOnModificationsFailed
        );
    }

    // ------------------------------------------------------------------
    // sepp-09: PLMN-ID consistency check on the received N32-f message
    // ------------------------------------------------------------------
    #[test]
    fn plmn_id_consistency_checked_on_receive() {
        // Matching PLMN: sender stamps 999-70, receiver binds 999-70 => OK.
        let (mut sender, mut receiver) = ctx_pair();
        sender.local_plmn_ids = vec![PlmnId::new(999, 70, 2)];
        receiver.peer_plmn_ids = vec![PlmnId::new(999, 70, 2)];
        let msg = protect_message(
            &sender,
            "POST",
            "/nudm-sdm/v1/supi",
            &[],
            Some(&sample_body()),
        )
        .unwrap();
        assert!(unprotect_message(&receiver, &msg).is_ok());

        // Mismatching PLMN: sender stamps 999-70, receiver binds 001-01 => reject.
        let (mut sender2, mut receiver2) = ctx_pair();
        sender2.local_plmn_ids = vec![PlmnId::new(999, 70, 2)];
        receiver2.peer_plmn_ids = vec![PlmnId::new(1, 1, 2)];
        let msg2 = protect_message(
            &sender2,
            "POST",
            "/nudm-sdm/v1/supi",
            &[],
            Some(&sample_body()),
        )
        .unwrap();
        let err = unprotect_message(&receiver2, &msg2).unwrap_err();
        assert_eq!(err.error_type, N32fErrorType::PolicyMismatch);

        // No binding (receiver has no peer PLMNs) => check skipped (compat).
        let (mut sender3, receiver3) = ctx_pair();
        sender3.local_plmn_ids = vec![PlmnId::new(999, 70, 2)];
        let msg3 = protect_message(
            &sender3,
            "POST",
            "/nudm-sdm/v1/supi",
            &[],
            Some(&sample_body()),
        )
        .unwrap();
        assert!(unprotect_message(&receiver3, &msg3).is_ok());
    }

    // ------------------------------------------------------------------
    // sepp-12: PrinsContext negotiated to A128GCM round-trips
    // ------------------------------------------------------------------
    #[test]
    fn prins_roundtrip_under_a128gcm() {
        let (mut sender, mut receiver) = ctx_pair();
        sender.jwe_enc = JweEnc::A128Gcm;
        receiver.jwe_enc = JweEnc::A128Gcm; // enc is also read from the header
        let msg = protect_message(
            &sender,
            "POST",
            "/nudm-sdm/v1/supi",
            &[],
            Some(&sample_body()),
        )
        .unwrap();
        // The JWE header advertises A128GCM.
        let hdr = b64url_decode(&msg.reformatted_data.protected).unwrap();
        assert!(String::from_utf8(hdr).unwrap().contains("A128GCM"));
        let rec = unprotect_message(&receiver, &msg).unwrap();
        let body: serde_json::Value = serde_json::from_slice(&rec.body.unwrap()).unwrap();
        assert_eq!(body["supi"], "imsi-001010000000001");
    }
}
