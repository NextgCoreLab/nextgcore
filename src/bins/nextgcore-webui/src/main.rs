//! NextGCore WebUI - Subscriber Management Dashboard
//!
//! Provides a web-based interface for managing 5G subscribers in the UDR/MongoDB backend.
//! Supports CRUD operations on subscriber profiles (IMSI, K, OPc, AMF, SQN, slice config).
//!
//! # Usage
//! ```bash
//! nextgcore-webui --db-uri mongodb://localhost:27017 --db-name nextgcore --port 3000
//! ```

use nextgcore_sbi::security::{SbiProfile, SBI_PROFILE_ENV};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};

use anyhow::{Context, Result};
use axum::{
    extract::{rejection::JsonRejection, Path, State},
    http::StatusCode,
    response::{Html, IntoResponse, Response},
    routing::get,
    Json, Router,
};
use clap::Parser;
use mongodb::bson::{doc, Bson, Document};
use nextgcore_dbi::types::NEXTGCORE_DEFAULT_DB_NAME;
use nextgcore_dbi::{Collection, DbiError, Store};
use serde::Serialize;
use tower_http::cors::CorsLayer;

/// Default MongoDB database, taken from nextgcore-dbi so the WebUI and the UDR
/// cannot disagree about where subscribers live.
const DEFAULT_DB_NAME: &str = NEXTGCORE_DEFAULT_DB_NAME;

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

#[derive(Parser, Debug)]
#[command(
    name = "nextgcore-webui",
    about = "NextGCore Subscriber Management WebUI"
)]
struct Args {
    /// MongoDB connection URI
    #[arg(long, default_value = "mongodb://localhost:27017")]
    db_uri: String,

    /// MongoDB database name.
    ///
    /// Must match what the UDR reads. nextgcore-dbi falls back to "nextgcore"
    /// (mongoc.rs) and docs/assets/webui/mongo-init.js seeds "nextgcore"; this
    /// used to default to "open5gs", so provisioning through the standalone UI
    /// without an explicit --db-name landed in a database the UDR never reads
    /// and presented as "subscriber not found" after a successful create.
    #[arg(long, default_value = DEFAULT_DB_NAME)]
    db_name: String,

    /// HTTP listen port
    #[arg(short, long, default_value_t = 3000)]
    port: u16,

    /// Listen address.
    ///
    /// Issue #118: defaults to LOOPBACK, not `0.0.0.0`. This is a subscriber
    /// provisioning interface; binding every interface by default maximised the
    /// blast radius of any other weakness. An operator that wants it reachable
    /// must name the management address explicitly.
    #[arg(long, default_value = "127.0.0.1")]
    listen: String,

    /// File containing the bearer token required on every `/api` request
    /// (issue #118).
    ///
    /// A file rather than a flag value so the secret is not visible in `ps` or
    /// the shell history. `NEXTGCORE_WEBUI_API_TOKEN` is the alternative source.
    /// Leading/trailing whitespace is trimmed so a trailing newline in the file
    /// is not part of the token.
    #[arg(long)]
    api_token_file: Option<String>,

    /// TLS certificate chain, PEM (issue #118). Required with `--tls-key`.
    #[arg(long)]
    tls_cert: Option<String>,

    /// TLS private key, PEM (issue #118).
    #[arg(long)]
    tls_key: Option<String>,

    /// Run with NO authentication and NO TLS. Local development only.
    ///
    /// The insecure path is the explicit opt-in and secure is the default, never
    /// the other way round: this interface can read and write permanent
    /// subscriber key material. Refused unless NEXTGCORE_SBI_PROFILE selects the
    /// dev profile (#1871): unset is production.
    #[arg(long)]
    insecure_dev: bool,
}

/// Environment variable carrying the `/api` bearer token, as an alternative to
/// `--api-token-file`.
const API_TOKEN_ENV: &str = "NEXTGCORE_WEBUI_API_TOKEN";

/// Minimum accepted length for the `/api` bearer token.
///
/// Not a strength estimate — just a floor that rejects obviously-placeholder
/// values like `test` or `secret` that would otherwise pass for a credential.
const MIN_API_TOKEN_LEN: usize = 16;

/// Refuse `--insecure-dev` under the production SBI profile (#1871).
///
/// `--insecure-dev` drops both TLS and the `/api` token, and that API reads and
/// writes K / OPc. TS 33.117 §4.2.5.1 (no cleartext authentication material) and
/// §4.2.3.2.4 (no unauthenticated management access) leave no production use for
/// it, so a deployment whose profile is production, which an unset
/// `NEXTGCORE_SBI_PROFILE` is, cannot start with it. A lab opts in by name with
/// `NEXTGCORE_SBI_PROFILE=dev`, as every NF does.
fn check_insecure_dev_allowed(args: &Args, profile: SbiProfile) -> Result<()> {
    if args.insecure_dev && profile.is_production() {
        anyhow::bail!(
            "refusing to start: --insecure-dev disables TLS and the /api token on the \
             subscriber key provisioning API, and the SBI profile is production \
             ({SBI_PROFILE_ENV} unset or production). Drop --insecure-dev and supply \
             --tls-cert/--tls-key and an API token, or set {SBI_PROFILE_ENV}=dev for \
             local development."
        );
    }
    Ok(())
}

/// Resolve the `/api` bearer token, or explain why startup must fail.
///
/// `Ok(None)` is returned ONLY for `--insecure-dev`. Otherwise a missing token is
/// a hard startup failure: a provisioning API that can read and write permanent
/// subscriber keys must not come up unauthenticated because a flag was forgotten
/// (TS 33.117 §4.2.3.2.4).
fn resolve_api_token(args: &Args) -> Result<Option<String>> {
    let from_file = match &args.api_token_file {
        Some(path) => Some(
            std::fs::read_to_string(path)
                .with_context(|| format!("failed to read --api-token-file {path}"))?
                .trim()
                .to_string(),
        ),
        None => None,
    };
    let token = from_file.or_else(|| {
        std::env::var(API_TOKEN_ENV)
            .ok()
            .map(|v| v.trim().to_string())
    });

    match token {
        Some(t) if t.len() >= MIN_API_TOKEN_LEN => Ok(Some(t)),
        Some(t) if t.is_empty() => anyhow::bail!(
            "the /api bearer token is empty; provide a real credential via \
             --api-token-file or {API_TOKEN_ENV}"
        ),
        Some(t) => anyhow::bail!(
            "the /api bearer token is {} characters; at least {MIN_API_TOKEN_LEN} are required",
            t.len()
        ),
        None if args.insecure_dev => Ok(None),
        None => anyhow::bail!(
            "refusing to start: the subscriber provisioning API would be \
             unauthenticated. Supply a bearer token via --api-token-file or \
             {API_TOKEN_ENV}, or pass --insecure-dev for local development only."
        ),
    }
}

/// Compare two secrets without leaking their common prefix length through timing.
///
/// Hand-written rather than pulling in a new workspace dependency for six lines.
/// The length comparison is deliberately NOT short-circuited into the loop: token
/// length is not the secret, and folding it in would make the loop bound depend on
/// the candidate.
fn secret_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// ---------------------------------------------------------------------------
// Data models (mirrors Open5GS subscriber schema)
// ---------------------------------------------------------------------------

/// A subscriber, from a request ([`requested_subscriber`]) or from the store
/// ([`stored_subscriber`]).
#[derive(Debug, Clone, Serialize)]
pub struct Subscriber {
    pub imsi: String,
    /// `None`, here and in the other members: the request does not have it. An update leaves
    /// the stored one (#3988), and a new record is without it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub msisdn: Option<Vec<String>>,
    pub security: SecurityContext,
    /// The AMBR of the UE. A new record gets the default one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ambr: Option<Document>,
    /// The slices as the record has them (#3930), so that a client that sends back what it
    /// read keeps the members that neither it nor this program knows. [`check_slice`] says
    /// what is checked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slice: Option<Vec<Document>>,
}

#[derive(Clone, Serialize)]
pub struct SecurityContext {
    pub k: String,
    /// Not stored when it is empty, like `op`: nextgcore-dbi takes an OPc that is there.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub opc: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub op: String,
    /// `None`: [`DEFAULT_AMF`] in a new record, and an update leaves the stored one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amf: Option<String>,
    /// AKA sequence number, a 48-bit counter (TS 33.102 6.3).
    ///
    /// i64, NOT String: this serialises to a BSON Int64, which is what the
    /// rest of the stack requires. nextgcore-dbi reads it with `get_i64`
    /// (subscription.rs) and advances it with `$inc` then a `$bit` 48-bit mask
    /// -- both numeric-only Mongo operators. While this was a String, a
    /// subscriber provisioned here read back as SQN 0 and the maintenance
    /// operators errored, so SQN_HE could never advance: AKA de-synchronised,
    /// AUTS re-sync failed repeatedly, and attach could block. The Node model
    /// (webui/server/models/subscriber.js) always used Schema.Types.Long.
    ///
    /// [`read_sqn`] accepts a String too, so documents written by the older
    /// build still load instead of failing the whole read.
    ///
    /// `None` (absent, null or empty): 0 in a new record, and an update leaves the stored
    /// one, which counts on while somebody edits the subscriber (#3930).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sqn: Option<i64>,
}

/// Manual `Debug` (no-auth-material-in-logs): the authentication material in
/// this type (k, opc, op, sqn) prints as `<redacted>`, so a future
/// `{:?}` in a log line cannot leak it.
impl std::fmt::Debug for SecurityContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut d = f.debug_struct("SecurityContext");
        d.field("k", &"<redacted>");
        d.field("opc", &"<redacted>");
        d.field("op", &"<redacted>");
        d.field("amf", &self.amf);
        d.field("sqn", &"<redacted>");
        d.finish()
    }
}

/// Accept each kind of number, or a String, for `sqn`; `Ok(None)` when there is none.
///
/// Existing deployments already hold String values written by the previous build. A
/// non-numeric string has no sensible reading, so it is an error, as is a fraction: that is
/// a client bug, not something to round silently.
fn read_sqn(security: &Document) -> Result<Option<i64>, String> {
    let sqn = match security.get("sqn") {
        None | Some(Bson::Null) => return Ok(None),
        Some(Bson::String(text)) if text.trim().is_empty() => return Ok(None),
        Some(Bson::String(text)) => text.trim().parse().ok(),
        Some(Bson::Int32(n)) => Some(i64::from(*n)),
        Some(Bson::Int64(n)) => Some(*n),
        // Every whole number up to 2^53 is exact.
        Some(Bson::Double(n)) if n.fract() == 0.0 && n.abs() < 9e15 => Some(*n as i64),
        Some(_) => None,
    };
    sqn.map(Some)
        .ok_or_else(|| "security.sqn must be an integer".to_string())
}

const DEFAULT_AMF: &str = "8000";

/// The subscriber of a request, for [`validate_subscriber`]. The errors have the name of the
/// member and not its value.
fn requested_subscriber(mut body: Document) -> Result<Subscriber, String> {
    clean_document(&mut body);
    let text = |of: &Document, member: &str, name: &str| match of.get(member) {
        None => Ok(String::new()),
        Some(Bson::String(text)) => Ok(text.trim().to_string()),
        Some(_) => Err(format!("{name} must be a string")),
    };
    let array = |member: &str| match body.get(member) {
        None => Ok(None),
        Some(Bson::Array(values)) => Ok(Some(values.clone())),
        Some(_) => Err(format!("{member} must be an array")),
    };
    let document = |member: &str| match body.get(member) {
        None => Ok(None),
        Some(Bson::Document(document)) => Ok(Some(document.clone())),
        Some(_) => Err(format!("{member} must be an object")),
    };
    let msisdn = |value| match value {
        Bson::String(msisdn) => Ok(msisdn),
        _ => Err("msisdn must be an array of strings".to_string()),
    };
    let msisdn = array("msisdn")?.map(|all| all.into_iter().map(msisdn).collect());
    let slice = |value| match value {
        Bson::Document(slice) => Ok(slice),
        _ => Err("slice must be an array of objects".to_string()),
    };
    let slice = array("slice")?.map(|all| all.into_iter().map(slice).collect());
    let security = document("security")?.unwrap_or_default();
    let amf = text(&security, "amf", "security.amf")?;
    Ok(Subscriber {
        imsi: text(&body, "imsi", "imsi")?,
        msisdn: msisdn.transpose()?,
        security: SecurityContext {
            k: text(&security, "k", "security.k")?,
            opc: text(&security, "opc", "security.opc")?,
            op: text(&security, "op", "security.op")?,
            // Empty is the default one.
            amf: security.contains_key("amf").then(|| match amf.is_empty() {
                true => DEFAULT_AMF.to_string(),
                false => amf,
            }),
            sqn: read_sqn(&security)?,
        },
        ambr: document("ambr")?,
        slice: slice.transpose()?,
    })
}

/// The subscriber of a record. A member that has another form than it should does not hide
/// the record, which can still be seen, put right and deleted. `None` without an IMSI.
fn stored_subscriber(record: &Document) -> Option<Subscriber> {
    let none = Document::new();
    let security = record.get_document("security").unwrap_or(&none);
    let text = |member| security.get_str(member).unwrap_or_default().to_string();
    let msisdn = match record.get("msisdn") {
        Some(Bson::Array(values)) => values.iter().filter_map(Bson::as_str).collect(),
        Some(Bson::String(msisdn)) => vec![msisdn.as_str()],
        _ => vec![],
    };
    let slice = record.get_array("slice").into_iter().flatten();
    Some(Subscriber {
        imsi: record.get_str("imsi").ok()?.to_string(),
        msisdn: Some(msisdn.into_iter().map(String::from).collect()),
        security: SecurityContext {
            k: text("k"),
            opc: text("opc"),
            op: text("op"),
            amf: Some(security.get_str("amf").unwrap_or(DEFAULT_AMF).to_string()),
            sqn: read_sqn(security).ok().flatten(),
        },
        ambr: record.get_document("ambr").ok().cloned(),
        slice: Some(slice.filter_map(Bson::as_document).cloned().collect()),
    })
}

/// Give a new subscriber what its record needs and the request does not have.
fn add_defaults(sub: &mut Subscriber) {
    fn default(of: &mut Document, member: &str, value: impl Into<Bson>) {
        if !of.contains_key(member) {
            of.insert(member, value);
        }
    }
    let ambr = || {
        let gbps = doc! { "value": 1, "unit": 3 };
        doc! { "downlink": gbps.clone(), "uplink": gbps }
    };
    sub.security.sqn.get_or_insert(0);
    let amf = &mut sub.security.amf;
    amf.get_or_insert_with(|| DEFAULT_AMF.to_string());
    sub.ambr.get_or_insert_with(ambr);
    for slice in sub.slice.iter_mut().flatten() {
        default(slice, "default_indicator", true);
        let sessions = slice.get_array_mut("session").into_iter().flatten();
        for session in sessions.filter_map(Bson::as_document_mut) {
            default(session, "ambr", ambr());
            default(session, "qos", doc! {});
            if let Ok(qos) = session.get_document_mut("qos") {
                default(qos, "index", 9);
                default(qos, "arp", doc! {});
                if let Ok(arp) = qos.get_document_mut("arp") {
                    default(arp, "priority_level", 8);
                    default(arp, "pre_emption_capability", 1);
                    default(arp, "pre_emption_vulnerability", 1);
                }
            }
        }
    }
}

/// Take out what a client sends for "none": null members, and an empty `sd`, which
/// nextgcore-dbi would warn of at each read.
fn clean_document(document: &mut Document) {
    fn clean(value: &mut Bson) {
        match value {
            Bson::Document(document) => clean_document(document),
            Bson::Array(values) => values.iter_mut().for_each(clean),
            _ => {}
        }
    }
    let is_none = |(member, value): &(&String, &Bson)| {
        **value == Bson::Null || (*member == "sd" && value.as_str() == Some(""))
    };
    let none: Vec<String> = document
        .iter()
        .filter(is_none)
        .map(|(member, _)| member.clone())
        .collect();
    for member in none {
        document.remove(member);
    }
    document.iter_mut().for_each(|(_, value)| clean(value));
}

// ---------------------------------------------------------------------------
// Read-path projection (issue #118)
// ---------------------------------------------------------------------------

/// The subscriber shape this API is allowed to RETURN.
///
/// Issue #118: the provisioning API used to serialise [`Subscriber`] directly, so
/// every read handed back `security.k` and `security.opc` — the permanent
/// subscriber key and the OPc derived from the operator key — as cleartext JSON.
/// TS 33.501 makes `K` the root of the whole 5G AKA trust chain: disclosure
/// permanently compromises authentication for that SUPI, and there is no recovery
/// short of re-provisioning the SIM. The 8-character truncation in the embedded
/// dashboard HTML was cosmetic; the raw JSON carried the full values.
///
/// THIS IS A SEPARATE TYPE ON PURPOSE, not `#[serde(skip_serializing)]` on
/// [`SecurityContext`]. Those fields must still serialise on the way OUT of this
/// process to MongoDB (that is how provisioning works), so a skip attribute
/// would have to be undone for the DB path and could be re-broken by anyone
/// adding a field. A projection type cannot leak a field it does not have:
/// `k`/`op`/`opc` are absent from [`SecurityView`] entirely, so re-introducing the
/// leak requires deliberately adding them back.
///
/// Provisioning stays write-only for key material: create/update accept `k`/`opc`
/// and answer with this view, never an echo of what was submitted.
#[derive(Debug, Clone, Serialize)]
pub struct SubscriberView {
    pub imsi: String,
    /// Absent, here and in the other members, when the request that this answers has none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub msisdn: Option<Vec<String>>,
    pub security: SecurityView,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ambr: Option<Document>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slice: Option<Vec<Document>>,
}

/// The non-secret part of a subscriber's security context.
///
/// `amf` is an authentication-management-field constant, not a secret, and `sqn`
/// is a replay counter the operator legitimately needs to see. `k`, `op` and
/// `opc` have no member here at all — see [`SubscriberView`].
#[derive(Clone, Serialize)]
pub struct SecurityView {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amf: Option<String>,
    /// Absent when the record, or the update that this answers, has none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sqn: Option<i64>,
    /// Whether key material is provisioned for this subscriber.
    ///
    /// An operator still needs to distinguish "provisioned" from "not
    /// provisioned" after the keys stopped being echoed back; this answers that
    /// without revealing anything about the value.
    pub key_provisioned: bool,
}

/// Manual `Debug` (no-auth-material-in-logs): the authentication material in
/// this type (sqn) prints as `<redacted>`, so a future
/// `{:?}` in a log line cannot leak it.
impl std::fmt::Debug for SecurityView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut d = f.debug_struct("SecurityView");
        d.field("amf", &self.amf);
        d.field("sqn", &"<redacted>");
        d.field("key_provisioned", &self.key_provisioned);
        d.finish()
    }
}

impl From<&Subscriber> for SubscriberView {
    fn from(sub: &Subscriber) -> Self {
        Self {
            imsi: sub.imsi.clone(),
            msisdn: sub.msisdn.clone(),
            security: SecurityView {
                amf: sub.security.amf.clone(),
                sqn: sub.security.sqn,
                key_provisioned: !sub.security.k.is_empty(),
            },
            ambr: sub.ambr.clone(),
            slice: sub.slice.clone(),
        }
    }
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

/// Reject a malformed subscriber before it reaches MongoDB.
///
/// Provisioning used to check only that `imsi` and `security.k` were non-empty.
/// Everything downstream then trusted the record, and
/// `nextgcore_ascii_to_hex` silently DROPS non-hex pairs and truncates -- so a
/// mistyped K was persisted wrong with no diagnostic and authentication simply
/// failed later for no visible reason. Catching it here is the cheap place.
///
/// Lengths follow TS 23.003 2.2 for the IMSI and the fixed widths the crypto
/// layer expects: K/OPc/OP are 16 bytes, AMF 2, SD 3.
///
/// The errors name the member, and do not have its value (#3930).
fn validate_subscriber(sub: &Subscriber) -> Result<(), String> {
    let imsi = &sub.imsi;
    if !(5..=15).contains(&imsi.len()) {
        return Err(format!(
            "imsi must be 5-15 digits (TS 23.003 2.2), got {}",
            imsi.len()
        ));
    }
    if !imsi.chars().all(|c| c.is_ascii_digit()) {
        return Err("imsi must be decimal digits only".to_string());
    }

    is_hex(&sub.security.k, 32, "security.k")?;
    // OPc and OP are each optional, but a supplied value must be well formed.
    // At least one is needed to derive an authentication vector.
    if !sub.security.opc.is_empty() {
        is_hex(&sub.security.opc, 32, "security.opc")?;
    }
    if !sub.security.op.is_empty() {
        is_hex(&sub.security.op, 32, "security.op")?;
    }
    if sub.security.opc.is_empty() && sub.security.op.is_empty() {
        return Err("one of security.opc or security.op is required".to_string());
    }
    if let Some(amf) = &sub.security.amf {
        is_hex(amf, 4, "security.amf")?;
    }

    let sqn = sub.security.sqn.unwrap_or(0);
    if sqn < 0 {
        return Err("security.sqn must not be negative".to_string());
    }
    if sqn as u64 > nextgcore_dbi::types::NEXTGCORE_MAX_SQN {
        return Err("security.sqn exceeds the 48-bit range (TS 33.102 6.3)".to_string());
    }

    let is_msisdn =
        |m: &String| (1..=15).contains(&m.len()) && m.bytes().all(|b| b.is_ascii_digit());
    if !sub.msisdn.iter().flatten().all(is_msisdn) {
        return Err("msisdn must be 1-15 digits (TS 23.003 3.3)".to_string());
    }

    if let Some(ambr) = &sub.ambr {
        check_ambr(ambr, "ambr")?;
    }
    for (i, slice) in sub.slice.iter().flatten().enumerate() {
        check_slice(slice, &format!("slice[{i}]"))?;
    }
    Ok(())
}

fn is_hex(s: &str, want: usize, field: &str) -> Result<(), String> {
    if s.len() != want {
        return Err(format!(
            "{field} must be {want} hex characters, got {}",
            s.len()
        ));
    }
    if !s.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("{field} must be hexadecimal"));
    }
    Ok(())
}

/// A DNN of TS 23.003 §9.1: labels of letters, digits and hyphens, at most 100 octets with
/// the length of each label. `*` is the wildcard DNN of TS 23.003 §9.2.1.
fn is_dnn(name: &str) -> bool {
    let is_label = |label: &str| {
        let known = |b: u8| b.is_ascii_alphanumeric() || b == b'-';
        (1..=63).contains(&label.len())
            && label.bytes().all(known)
            && !label.starts_with('-')
            && !label.ends_with('-')
    };
    name == "*" || (name.len() < 100 && name.split('.').all(is_label))
}

/// The integer `member`, which may be absent. nextgcore-dbi reads 32-bit integers.
fn check_integer(
    of: &Document,
    member: &str,
    allowed: std::ops::RangeInclusive<i32>,
    name: &str,
) -> Result<(), String> {
    match of.get(member) {
        None => Ok(()),
        Some(Bson::Int32(n)) if allowed.contains(n) => Ok(()),
        Some(_) => Err(format!(
            "{name}.{member} must be an integer from {} to {}",
            allowed.start(),
            allowed.end()
        )),
    }
}

/// The object `member`, which may be absent.
fn object<'a>(of: &'a Document, member: &str, name: &str) -> Result<Option<&'a Document>, String> {
    match of.get(member) {
        None => Ok(None),
        Some(Bson::Document(object)) => Ok(Some(object)),
        Some(_) => Err(format!("{name}.{member} must be an object")),
    }
}

fn required(of: &Document, member: &str, name: &str) -> Result<(), String> {
    match of.contains_key(member) {
        true => Ok(()),
        false => Err(format!("{name}.{member} is missing")),
    }
}

/// The largest unit of a bit rate: bit/s, kbit/s, Mbit/s, Gbit/s, Tbit/s.
const MAX_BITRATE_UNIT: i32 = 4;

fn check_ambr(ambr: &Document, name: &str) -> Result<(), String> {
    for direction in ["downlink", "uplink"] {
        if let Some(rate) = object(ambr, direction, name)? {
            let name = format!("{name}.{direction}");
            required(rate, "value", &name)?;
            required(rate, "unit", &name)?;
            check_integer(rate, "value", 0..=i32::MAX, &name)?;
            check_integer(rate, "unit", 0..=MAX_BITRATE_UNIT, &name)?;
        }
    }
    Ok(())
}

/// Check the members of a slice that this program knows. Others go through (#3930).
fn check_slice(slice: &Document, name: &str) -> Result<(), String> {
    required(slice, "sst", name)?;
    check_integer(slice, "sst", 0..=255, name)?;
    if let Some(sd) = slice.get("sd") {
        is_hex(sd.as_str().unwrap_or_default(), 6, &format!("{name}.sd"))?;
    }
    if matches!(slice.get("default_indicator"), Some(value) if value.as_bool().is_none()) {
        return Err(format!("{name}.default_indicator must be true or false"));
    }
    let sessions = match slice.get("session") {
        None => return Ok(()),
        Some(Bson::Array(sessions)) => sessions,
        Some(_) => return Err(format!("{name}.session must be an array")),
    };
    for (i, session) in sessions.iter().enumerate() {
        let name = format!("{name}.session[{i}]");
        let Some(session) = session.as_document() else {
            return Err(format!("{name} must be an object"));
        };
        if !session.get_str("name").is_ok_and(is_dnn) {
            return Err(format!("{name}.name must be a DNN (TS 23.003 9.1)"));
        }
        // The PDU session type of TS 24.501 9.11.4.11: IPv4, IPv6, IPv4v6, Unstructured,
        // Ethernet. IPv4v6 without it.
        check_integer(session, "type", 1..=5, &name)?;
        // The core takes nothing else for an answer (#3947).
        if matches!(session.get("secondary_auth"), Some(value) if value.as_bool().is_none()) {
            return Err(format!("{name}.secondary_auth must be true or false"));
        }
        if let Some(ambr) = object(session, "ambr", &name)? {
            check_ambr(ambr, &format!("{name}.ambr"))?;
        }
        if let Some(qos) = object(session, "qos", &name)? {
            let name = format!("{name}.qos");
            check_integer(qos, "index", 0..=255, &name)?;
            if let Some(arp) = object(qos, "arp", &name)? {
                let name = format!("{name}.arp");
                for member in [
                    "priority_level",
                    "pre_emption_capability",
                    "pre_emption_vulnerability",
                ] {
                    check_integer(arp, member, 0..=255, &name)?;
                }
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Application state
// ---------------------------------------------------------------------------

struct AppState {
    db_uri: String,
    db_name: String,
    /// The subscribers, once the store has answered (#3165): one client for the process.
    subscribers: Mutex<Option<Collection>>,
    /// Bearer token every `/api` request must present (issue #118).
    ///
    /// `None` means `--insecure-dev`: authentication is disabled. Kept as an
    /// `Option` rather than an empty string so "no auth" cannot be reached by
    /// accident — an empty token would otherwise match an empty header.
    api_token: Option<String>,
}

type SharedState = Arc<AppState>;

impl AppState {
    fn new(db_uri: String, db_name: String, api_token: Option<String>) -> Self {
        Self {
            db_uri,
            db_name,
            subscribers: Mutex::default(),
            api_token,
        }
    }

    /// Run `calls` on the subscribers, off the async threads.
    async fn db<T: Send + 'static>(
        self: &Arc<Self>,
        calls: impl FnOnce(&Collection) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let state = Arc::clone(self);
        nextgcore_dbi::run_blocking(move || calls(&state.subscribers()?)).await
    }

    /// The subscribers. Blocking, as all calls on them: see [`nextgcore_dbi::run_blocking`].
    fn subscribers(&self) -> Result<Collection> {
        let known = || {
            let known = self.subscribers.lock();
            known.unwrap_or_else(PoisonError::into_inner)
        };
        if let Some(subscribers) = &*known() {
            return Ok(subscribers.clone());
        }
        // Not under the lock: with a store that does not answer, each request would wait for
        // all before it.
        let store = Store::connect(&self.db_uri).context("failed to connect to MongoDB")?;
        let new = store.with_database(&self.db_name).collection("subscribers");
        Ok(known().get_or_insert(new).clone())
    }
}

/// The answer when the store failed: 503 when it cannot be reached or does not answer in
/// time. For a call without an answer in time it says that a write may have been done.
fn store_failure(e: &anyhow::Error) -> Response {
    let cause = e.downcast_ref::<DbiError>();
    let text = match cause {
        Some(timeout @ DbiError::Timeout(_)) => format!("{e}: {timeout}"),
        _ => e.to_string(),
    };
    let status = if cause.is_some_and(is_unavailable) {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    };
    (status, text).into_response()
}

fn is_unavailable(e: &DbiError) -> bool {
    use mongodb::error::ErrorKind;
    match e {
        DbiError::Timeout(_) | DbiError::Busy => true,
        DbiError::MongoDb(e) => matches!(
            *e.kind,
            ErrorKind::ServerSelection { .. }
                | ErrorKind::Io(_)
                | ErrorKind::ConnectionPoolCleared { .. }
        ),
        _ => false,
    }
}

/// A request path as a log line may show it: `/api/subscribers/{imsi}` without the IMSI
/// (#3878).
fn logged_path(path: &str) -> String {
    match path.strip_prefix("/api/subscribers/") {
        Some("count") | None => nextgcore_sbi::log_redact::redact_uri(path),
        Some(_) => format!("/api/subscribers/{}", nextgcore_sbi::log_redact::REDACTED),
    }
}

/// Require a valid bearer token on every `/api` request (issue #118).
///
/// Before this the `/api/subscribers*` routes carried no authentication at all,
/// so anyone who could reach the listener could read and write subscriber
/// records. TS 33.117 §4.2.3.2.4 requires authentication on a management
/// interface handling sensitive data.
///
/// Fails closed: any missing, malformed or non-matching credential is 401 with a
/// `WWW-Authenticate` challenge, and the body never says which of those it was —
/// distinguishing "no such token" from "wrong token" is free information for an
/// attacker.
async fn require_api_token(
    State(state): State<SharedState>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let Some(expected) = state.api_token.as_deref() else {
        // --insecure-dev. Logged on every request, not just at startup, so an
        // unauthenticated deployment cannot quietly become the steady state.
        log::warn!(
            "INSECURE: serving {} {} with authentication disabled (--insecure-dev)",
            request.method(),
            logged_path(request.uri().path())
        );
        return next.run(request).await;
    };

    let presented = request
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim);

    match presented {
        Some(token) if secret_eq(token, expected) => next.run(request).await,
        _ => {
            log::warn!(
                "rejected unauthenticated {} {}",
                request.method(),
                logged_path(request.uri().path())
            );
            (
                StatusCode::UNAUTHORIZED,
                [(
                    axum::http::header::WWW_AUTHENTICATE,
                    "Bearer realm=\"nextgcore-webui\"",
                )],
                "unauthorized",
            )
                .into_response()
        }
    }
}

// ---------------------------------------------------------------------------
// API handlers
// ---------------------------------------------------------------------------

/// Build the JSON response for one subscriber.
///
/// Issue #118: the ONLY place a single subscriber becomes a response body, so the
/// projection through [`SubscriberView`] cannot be bypassed by editing one handler.
/// Tested on the produced BYTES, not on the type, so reverting it is a test failure.
fn subscriber_response(sub: &Subscriber) -> Response {
    Json(SubscriberView::from(sub)).into_response()
}

/// Build the JSON response for a list of subscribers. See [`subscriber_response`].
fn subscriber_list_response(subs: &[Subscriber]) -> Response {
    let view: Vec<SubscriberView> = subs.iter().map(SubscriberView::from).collect();
    Json(view).into_response()
}

async fn list_subscribers(State(state): State<SharedState>) -> Response {
    match state.db(db_list_subscribers).await {
        // Issue #118: projected through SubscriberView, which has no k/op/opc
        // member, so the long-term key cannot leave over this API.
        Ok(subs) => subscriber_list_response(&subs),
        Err(e) => store_failure(&e),
    }
}

async fn get_subscriber(State(state): State<SharedState>, Path(imsi): Path<String>) -> Response {
    match state.db(move |c| db_get_subscriber(c, &imsi)).await {
        // Issue #118: key material is never returned — see SubscriberView.
        Ok(Some(sub)) => subscriber_response(&sub),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => store_failure(&e),
    }
}

/// The subscriber of a request, or the answer to one that has none. The texts of `axum` and
/// `serde` would have values of the body.
fn requested(
    body: Result<Json<Document>, JsonRejection>,
) -> Result<Subscriber, (StatusCode, String)> {
    let Json(body) = body.map_err(|e| match e.status() {
        StatusCode::UNPROCESSABLE_ENTITY | StatusCode::BAD_REQUEST => {
            let text = "the body must be a JSON object";
            (StatusCode::BAD_REQUEST, text.to_string())
        }
        status => (status, "the body cannot be read".to_string()),
    })?;
    requested_subscriber(body).map_err(|e| (StatusCode::BAD_REQUEST, e))
}

async fn create_subscriber(
    State(state): State<SharedState>,
    body: Result<Json<Document>, JsonRejection>,
) -> Response {
    let mut sub = match requested(body) {
        Ok(sub) => sub,
        Err(refused) => return refused.into_response(),
    };
    add_defaults(&mut sub);
    if let Err(e) = validate_subscriber(&sub).and_then(|()| every_session_has_a_type(&sub)) {
        return (StatusCode::BAD_REQUEST, e).into_response();
    }
    let new = sub.clone();
    match state.db(move |c| db_create_subscriber(c, &new)).await {
        // Issue #118: the 201 must not echo the submitted k/opc back either —
        // provisioning is write-only for key material.
        Ok(true) => (StatusCode::CREATED, subscriber_response(&sub)).into_response(),
        Ok(false) => (StatusCode::CONFLICT, "there is a subscriber with this IMSI").into_response(),
        Err(e) => store_failure(&e),
    }
}

async fn update_subscriber(
    State(state): State<SharedState>,
    Path(imsi): Path<String>,
    body: Result<Json<Document>, JsonRejection>,
) -> Response {
    let mut sub = match requested(body) {
        Ok(sub) => sub,
        Err(refused) => return refused.into_response(),
    };
    if sub.imsi != imsi {
        let error = "the imsi must be the one of the path";
        return (StatusCode::BAD_REQUEST, error).into_response();
    }
    // Issue #118, key-PRESERVING update. Once reads stopped echoing `k`/`opc`, no
    // client can round-trip them — including this daemon's own dashboard, which
    // used to prefill the edit form from the GET response. An update that omits
    // key material therefore means "leave the keys alone", not "blank them".
    //
    // Without this the edit path would submit an empty `k` and either 400 (best
    // case) or overwrite a provisioned key with nothing. Omission is now the
    // safe operation and re-keying requires explicitly supplying a new value.
    if sub.security.k.trim().is_empty() {
        let of = imsi.clone();
        match state.db(move |c| db_get_subscriber(c, &of)).await {
            Ok(Some(existing)) => {
                sub.security.k = existing.security.k;
                // OP/OPc travel with K: a partial carry-over could pair a stored
                // K with a submitted OPc from a different credential set.
                if sub.security.opc.trim().is_empty() && sub.security.op.trim().is_empty() {
                    sub.security.opc = existing.security.opc;
                    sub.security.op = existing.security.op;
                }
            }
            Ok(None) => return StatusCode::NOT_FOUND.into_response(),
            Err(e) => return store_failure(&e),
        }
    }

    // Update validates too: an update writes the same document shape, so
    // skipping it here would leave a hole straight to the create-path defect.
    // Runs AFTER the carry-over so a key-preserving update still has to produce a
    // fully valid document.
    if let Err(e) = validate_subscriber(&sub) {
        return (StatusCode::BAD_REQUEST, e).into_response();
    }
    let new = sub.clone();
    match state
        .db(move |c| db_update_subscriber(c, &imsi, &new))
        .await
    {
        // Issue #118: as for create — no echo of key material.
        Ok(true) => subscriber_response(&sub),
        Ok(false) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => store_failure(&e),
    }
}

async fn delete_subscriber(State(state): State<SharedState>, Path(imsi): Path<String>) -> Response {
    match state.db(move |c| db_delete_subscriber(c, &imsi)).await {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => store_failure(&e),
    }
}

async fn subscriber_count(State(state): State<SharedState>) -> Response {
    match state.db(|c| c.count().context("count failed")).await {
        Ok(count) => Json(serde_json::json!({ "count": count })).into_response(),
        Err(e) => store_failure(&e),
    }
}

/// The records of a store can have sessions without a `type`, which are IPv4v6, and an update
/// takes them. A new subscriber has to say it, so that a misspelt member is seen.
fn every_session_has_a_type(sub: &Subscriber) -> Result<(), String> {
    let sessions = |slice: &Document| slice.get_array("session").cloned().unwrap_or_default();
    let mut sessions = sub.slice.iter().flatten().flat_map(sessions);
    let typed = |s: Bson| s.as_document().is_some_and(|s| s.contains_key("type"));
    match sessions.all(typed) {
        true => Ok(()),
        false => Err("a session of a new subscriber must have a type".to_string()),
    }
}

// ---------------------------------------------------------------------------
// Database operations (using nextgcore-dbi patterns via direct MongoDB)
// ---------------------------------------------------------------------------

fn db_list_subscribers(coll: &Collection) -> Result<Vec<Subscriber>> {
    let mut subs = Vec::new();
    let mut unreadable = 0;
    for doc in coll.find(mongodb::bson::doc! {}).context("find failed")? {
        let doc = doc.context("cursor error")?;
        match stored_subscriber(&doc) {
            Some(sub) => subs.push(sub),
            None => unreadable += 1,
        }
    }
    if unreadable > 0 {
        log::warn!("{unreadable} subscriber records have no IMSI and are not in the list");
    }
    Ok(subs)
}

fn db_get_subscriber(coll: &Collection, imsi: &str) -> Result<Option<Subscriber>> {
    let filter = mongodb::bson::doc! { "imsi": imsi };
    let found = coll.find_one(filter, None).context("find_one failed")?;
    Ok(found.as_ref().and_then(stored_subscriber))
}

/// `false`: there is a subscriber with this IMSI, which stays as it is. So a create that
/// got no answer in time can be repeated, and does not add a second one (#2930).
fn db_create_subscriber(coll: &Collection, sub: &Subscriber) -> Result<bool> {
    let mut doc = mongodb::bson::to_document(sub).context("serialize subscriber")?;
    // The filter puts it into the new document.
    doc.remove("imsi");
    let upsert = mongodb::options::UpdateOptions::builder()
        .upsert(true)
        .build();
    let result = coll
        .update_one(
            mongodb::bson::doc! { "imsi": &sub.imsi },
            mongodb::bson::doc! { "$setOnInsert": doc },
            upsert,
        )
        .context("insert failed")?;
    Ok(result.upserted_id.is_some())
}

/// `false`: no such subscriber. One that has these values already is found: the update
/// before may have got no answer in time (#2930). What a [`Subscriber`] has no member for
/// stays in the record, such as `security.nswoAllowed` (#2657).
fn db_update_subscriber(coll: &Collection, imsi: &str, sub: &Subscriber) -> Result<bool> {
    let filter = mongodb::bson::doc! { "imsi": imsi };
    let mut doc = mongodb::bson::to_document(sub).context("serialize subscriber")?;
    if let Some(mongodb::bson::Bson::Document(security)) = doc.remove("security") {
        for (member, value) in security {
            doc.insert(format!("security.{member}"), value);
        }
    }
    let mut change = doc! { "$set": doc };
    // The key material of the update is all there is: with an OPc from before, nextgcore-dbi
    // would not use a new OP.
    let security = &sub.security;
    let none = [
        ("security.opc", &security.opc),
        ("security.op", &security.op),
    ];
    let none = none.into_iter().filter(|(_, value)| value.is_empty());
    let none: Document = none
        .map(|(member, _)| (member.to_string(), "".into()))
        .collect();
    if !none.is_empty() {
        change.insert("$unset", none);
    }
    let result = coll
        .update_one(filter, change, None)
        .context("update_one failed")?;
    Ok(result.matched_count > 0)
}

fn db_delete_subscriber(coll: &Collection, imsi: &str) -> Result<bool> {
    let filter = mongodb::bson::doc! { "imsi": imsi };
    let result = coll.delete_one(filter).context("delete_one failed")?;
    if result.deleted_count == 0 {
        return Ok(false);
    }
    // #3971: what the UDR keeps about its slices, which the UDR removes itself if this fails,
    // and what the HSS keeps about its registration in the IMS.
    for kept in [
        nextgcore_dbi::given_slices::COLLECTION,
        nextgcore_dbi::ims_registration::COLLECTION,
    ] {
        let of_it = doc! { "_id": format!("imsi-{imsi}") };
        if let Err(e) = coll.beside(kept).delete_one(of_it) {
            log::warn!("The document of a deleted subscriber in {kept} is left: {e}");
        }
    }
    Ok(true)
}

// ---------------------------------------------------------------------------
// Embedded HTML dashboard
// ---------------------------------------------------------------------------

async fn serve_dashboard() -> Html<&'static str> {
    Html(DASHBOARD_HTML)
}

const DASHBOARD_HTML: &str = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>NextGCore - Subscriber Management</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#0f172a;color:#e2e8f0;min-height:100vh}
.header{background:linear-gradient(135deg,#1e293b 0%,#0f172a 100%);border-bottom:1px solid #334155;padding:1rem 2rem;display:flex;align-items:center;gap:1rem}
.header h1{font-size:1.5rem;font-weight:700;background:linear-gradient(135deg,#38bdf8,#818cf8);-webkit-background-clip:text;-webkit-text-fill-color:transparent}
.header .badge{background:#1e40af;color:#93c5fd;padding:0.25rem 0.5rem;border-radius:4px;font-size:0.75rem}
.container{max-width:1200px;margin:0 auto;padding:2rem}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:1rem;margin-bottom:2rem}
.stat-card{background:#1e293b;border:1px solid #334155;border-radius:8px;padding:1.5rem}
.stat-card .label{color:#94a3b8;font-size:0.875rem;margin-bottom:0.5rem}
.stat-card .value{font-size:2rem;font-weight:700;color:#38bdf8}
.toolbar{display:flex;gap:1rem;margin-bottom:1rem;flex-wrap:wrap}
.toolbar input{background:#1e293b;border:1px solid #334155;color:#e2e8f0;padding:0.5rem 1rem;border-radius:6px;flex:1;min-width:200px}
.toolbar input:focus{outline:none;border-color:#38bdf8}
.btn{padding:0.5rem 1rem;border:none;border-radius:6px;cursor:pointer;font-weight:600;transition:all 0.2s}
.btn-primary{background:#2563eb;color:#fff}.btn-primary:hover{background:#1d4ed8}
.btn-danger{background:#dc2626;color:#fff}.btn-danger:hover{background:#b91c1c}
.btn-sm{padding:0.25rem 0.5rem;font-size:0.8rem}
table{width:100%;border-collapse:collapse;background:#1e293b;border-radius:8px;overflow:hidden}
thead th{background:#334155;padding:0.75rem 1rem;text-align:left;font-size:0.8rem;text-transform:uppercase;color:#94a3b8}
tbody td{padding:0.75rem 1rem;border-bottom:1px solid #1e293b}
tbody tr{border-bottom:1px solid #334155}
tbody tr:hover{background:#334155}
.modal-overlay{display:none;position:fixed;top:0;left:0;right:0;bottom:0;background:rgba(0,0,0,0.7);z-index:100;align-items:center;justify-content:center}
.modal-overlay.active{display:flex}
.modal{background:#1e293b;border:1px solid #334155;border-radius:12px;padding:2rem;width:90%;max-width:600px;max-height:90vh;overflow-y:auto}
.modal h2{margin-bottom:1.5rem;color:#38bdf8}
.form-group{margin-bottom:1rem}
.form-group label{display:block;color:#94a3b8;font-size:0.875rem;margin-bottom:0.25rem}
.form-group input,.form-group select{width:100%;background:#0f172a;border:1px solid #334155;color:#e2e8f0;padding:0.5rem;border-radius:4px}
.form-row{display:grid;grid-template-columns:1fr 1fr;gap:1rem}
.modal-actions{display:flex;gap:0.5rem;justify-content:flex-end;margin-top:1.5rem}
.mono{font-family:'JetBrains Mono',monospace;font-size:0.85rem}
.empty{text-align:center;padding:3rem;color:#64748b}
</style>
</head>
<body>
<div class="header">
  <h1>NextGCore</h1>
  <span class="badge">Subscriber Management</span>
  <span class="badge" id="countBadge">Loading...</span>
</div>
<div class="container">
  <div class="stats" id="stats">
    <div class="stat-card"><div class="label">Total Subscribers</div><div class="value" id="totalCount">-</div></div>
    <div class="stat-card"><div class="label">Status</div><div class="value" style="font-size:1rem;color:#22c55e" id="dbStatus">Connecting...</div></div>
  </div>
  <div class="toolbar">
    <input type="text" id="searchInput" placeholder="Search by IMSI..." oninput="filterTable()">
    <button class="btn btn-primary" onclick="openAdd()">+ Add Subscriber</button>
  </div>
  <table>
    <thead><tr><th>IMSI</th><th>MSISDN</th><th>Key</th><th>SQN</th><th>AMF</th><th>Slices</th><th>Actions</th></tr></thead>
    <tbody id="subTable"></tbody>
  </table>
  <div class="empty" id="emptyMsg" style="display:none">No subscribers found. Click "+ Add Subscriber" to get started.</div>
</div>

<div class="modal-overlay" id="modal">
  <div class="modal">
    <h2 id="modalTitle">Add Subscriber</h2>
    <input type="hidden" id="editMode" value="add">
    <div class="form-group"><label>IMSI</label><input id="fImsi" class="mono" placeholder="001010000000001" maxlength="15"></div>
    <div class="form-group"><label>MSISDN (comma-separated)</label><input id="fMsisdn" placeholder="0000000001"></div>
    <div class="form-row">
      <div class="form-group"><label>K (hex, 32 chars)</label><input id="fK" class="mono" placeholder="blank on edit = keep stored key" maxlength="32"></div>
      <div class="form-group"><label>OPc (hex, 32 chars)</label><input id="fOPc" class="mono" placeholder="blank on edit = keep stored OPc" maxlength="32"></div>
    </div>
    <div class="form-row">
      <div class="form-group"><label>AMF</label><input id="fAMF" class="mono" value="8000" maxlength="4"></div>
      <div class="form-group"><label>SQN</label><input id="fSQN" class="mono" value="" placeholder="0 for a new subscriber"></div>
    </div>
    <h3 style="margin:1rem 0 0.5rem;color:#818cf8;font-size:0.95rem">Slice and Session</h3>
    <div class="label" id="fMore" style="color:#94a3b8;font-size:0.8rem;margin-bottom:0.5rem"></div>
    <div class="form-row">
      <div class="form-group"><label>SST</label><input id="fSST" type="number" value="1" min="0" max="255"></div>
      <div class="form-group"><label>SD (hex, optional)</label><input id="fSD" class="mono" placeholder="000001"></div>
    </div>
    <div class="form-row">
      <div class="form-group"><label>APN / DNN</label><input id="fDNN" value="internet"></div>
      <div class="form-group"><label>Session Type</label>
        <select id="fSessType"><option value="1">IPv4</option><option value="2">IPv6</option><option value="3">IPv4v6</option><option value="5">Ethernet</option></select>
      </div>
    </div>
    <div class="form-row">
      <div class="form-group"><label>Session DL AMBR</label><input id="fDL" type="number" min="0"></div>
      <div class="form-group"><label>Unit</label><select id="fDLUnit"><option value="0">bit/s</option><option value="1">kbit/s</option><option value="2">Mbit/s</option><option value="3">Gbit/s</option><option value="4">Tbit/s</option></select></div>
    </div>
    <div class="form-row">
      <div class="form-group"><label>Session UL AMBR</label><input id="fUL" type="number" min="0"></div>
      <div class="form-group"><label>Unit</label><select id="fULUnit"><option value="0">bit/s</option><option value="1">kbit/s</option><option value="2">Mbit/s</option><option value="3">Gbit/s</option><option value="4">Tbit/s</option></select></div>
    </div>
    <div class="modal-actions">
      <button class="btn" style="background:#334155;color:#e2e8f0" onclick="closeModal()">Cancel</button>
      <button class="btn btn-primary" onclick="saveSub()">Save</button>
    </div>
  </div>
</div>

<script>
const API='/api/subscribers';
let allSubs=[];
// The subscriber in the form as it was read, and what each field showed of it.
let formSub={};
let shown={};
const SESSION_TYPES={1:'IPv4',2:'IPv6',3:'IPv4v6',4:'Unstructured',5:'Ethernet'};
const el=id=>document.getElementById(id);
const field=id=>el(id).value.trim();
const changed=(...ids)=>ids.some(id=>field(id)!==shown[id]);
// A field without a number becomes null, which the API refuses with the name of the member.
const number=id=>field(id)===''?null:Number(field(id));
// The values of a record are shown as text.
const node=(tag,text='',cls='')=>{const n=document.createElement(tag);n.textContent=text;n.className=cls;return n};
// A record can have been written by something else, in another form.
const obj=v=>v&&typeof v==='object'?v:{};
const list=v=>Array.isArray(v)?v.map(obj):[];

// Issue #118: /api requires a bearer token. Held in sessionStorage so it is gone
// when the tab closes and never written to localStorage or the URL.
function apiToken(){
  let t=sessionStorage.getItem('ngcToken');
  if(!t){t=prompt('API token for subscriber provisioning:')||'';if(t)sessionStorage.setItem('ngcToken',t)}
  return t;
}
function clearToken(){sessionStorage.removeItem('ngcToken')}
async function api(path,opts){
  const o=opts||{};
  o.headers=Object.assign({},o.headers||{},{'Authorization':'Bearer '+apiToken()});
  const r=await fetch(path,o);
  if(r.status===401){clearToken();throw new Error('Unauthorized - check the API token')}
  if(!r.ok)throw new Error((await r.text())||'HTTP '+r.status);
  return r;
}

async function load(){
  try{
    const [subs,cnt]=await Promise.all([api(API).then(r=>r.json()),api(API+'/count').then(r=>r.json())]);
    allSubs=subs;
    document.getElementById('totalCount').textContent=cnt.count;
    document.getElementById('countBadge').textContent=cnt.count+' subscribers';
    document.getElementById('dbStatus').textContent='Connected';
    document.getElementById('dbStatus').style.color='#22c55e';
    renderTable(subs);
  }catch(e){
    document.getElementById('dbStatus').textContent='Error: '+e.message;
    document.getElementById('dbStatus').style.color='#ef4444';
  }
}

function renderTable(subs){
  const tb=document.getElementById('subTable');
  const em=document.getElementById('emptyMsg');
  em.style.display=subs.length?'none':'block';
  tb.replaceChildren(...subs.map(row));
}

function row(s){
  const button=(text,cls,act)=>{const b=node('button',text,'btn btn-sm '+cls);b.onclick=()=>act(s.imsi);return b};
  const slices=node('td'),actions=node('td'),tr=node('tr');
  slices.append(...list(s.slice).map(sl=>node('div',sliceText(sl))));
  actions.append(button('Edit','btn-primary',openEdit),' ',button('Delete','btn-danger',deleteSub));
  const sqn=s.security.sqn;
  tr.append(node('td',s.imsi,'mono'),node('td',s.msisdn.join(', ')),
    node('td',s.security.key_provisioned?'provisioned':'MISSING','mono'),
    node('td',sqn===undefined?'-':sqn,'mono'),node('td',s.security.amf,'mono'),slices,actions);
  return tr;
}

function sliceText(sl){
  const type=t=>SESSION_TYPES[t===undefined?3:t]||'type '+t;
  const auth=v=>v===true?', secondary authentication':v===false||v==null?'':', secondary_auth cannot be read';
  const sessions=list(sl.session).map(x=>(x.name??'-')+' ('+type(x.type)+auth(x.secondary_auth)+')');
  return 'SST:'+(sl.sst??'-')+(sl.sd?'/SD:'+sl.sd:'')+(sessions.length?' '+sessions.join(', '):'');
}

function filterTable(){
  const q=document.getElementById('searchInput').value.toLowerCase();
  renderTable(allSubs.filter(s=>s.imsi.toLowerCase().includes(q)));
}

function openForm(mode,sub){
  formSub=sub;
  const slices=list(sub.slice),sl=obj(slices[0]);
  const sessions=list(sl.session),sess=obj(sessions[0]);
  const dl=obj(obj(sess.ambr).downlink),ul=obj(obj(sess.ambr).uplink);
  // Issue #118: the API no longer returns k/opc, so these start EMPTY and an
  // empty submission leaves the stored keys untouched (key-preserving update).
  const values={fImsi:sub.imsi,fMsisdn:(sub.msisdn||[]).join(','),fK:'',fOPc:'',
    fAMF:sub.security.amf,fSQN:sub.security.sqn,fSST:sl.sst,fSD:sl.sd,fDNN:sess.name,fSessType:sess.type,
    fDL:dl.value,fDLUnit:dl.unit,fUL:ul.value,fULUnit:ul.unit};
  shown={};
  for(const id in values){
    el(id).value=values[id]===undefined?'':String(values[id]);
    // Read back: a select shows nothing for a value that it does not have.
    shown[id]=field(id);
  }
  el('editMode').value=mode;
  el('modalTitle').textContent=mode==='add'?'Add Subscriber':'Edit Subscriber';
  el('fImsi').disabled=mode!=='add';
  el('fMore').textContent=slices.length>1||sessions.length>1
    ?`This is slice 1 of ${slices.length}, session 1 of ${sessions.length}. The others stay as they are.`:'';
  el('modal').classList.add('active');
}

function openAdd(){
  const gbps={value:1,unit:3};
  openForm('add',{imsi:'',msisdn:[],security:{amf:'8000'},
    slice:[{sst:1,session:[{name:'internet',type:1,ambr:{downlink:gbps,uplink:gbps}}]}]});
}

function openEdit(imsi){
  const s=allSubs.find(x=>x.imsi===imsi);
  if(s)openForm('edit',s);
}

function closeModal(){document.getElementById('modal').classList.remove('active')}

async function saveSub(){
  const mode=field('editMode');
  // What was read, with what was changed in the form: the rest of the record stays.
  const sub=JSON.parse(JSON.stringify(formSub));
  sub.imsi=field('fImsi');
  if(changed('fMsisdn'))sub.msisdn=field('fMsisdn').split(',').map(s=>s.trim()).filter(Boolean);
  sub.security={k:field('fK'),opc:field('fOPc'),amf:field('fAMF')};
  // The core counts the SQN on while the form is open.
  if(changed('fSQN'))sub.security.sqn=field('fSQN');
  const first=(of,member)=>{const all=of[member]||(of[member]=[]);return all[0]||(all[0]={})};
  if(changed('fSST'))first(sub,'slice').sst=number('fSST');
  if(changed('fSD'))first(sub,'slice').sd=field('fSD');
  const session=()=>first(first(sub,'slice'),'session');
  if(changed('fDNN'))session().name=field('fDNN');
  if(changed('fSessType'))session().type=number('fSessType');
  for(const [member,id] of [['downlink','fDL'],['uplink','fUL']]){
    if(!changed(id,id+'Unit'))continue;
    const sess=session();
    sess.ambr=Object.assign({},obj(sess.ambr),{[member]:{value:number(id),unit:number(id+'Unit')}});
  }
  if(!sub.imsi){alert('IMSI is required');return}
  // On add, K is mandatory. On edit, leaving K blank preserves the stored key.
  if(mode==='add'&&!sub.security.k){alert('K is required for a new subscriber');return}
  try{
    const h={'Content-Type':'application/json'};
    if(mode==='add'){await api(API,{method:'POST',headers:h,body:JSON.stringify(sub)})}
    else{await api(API+'/'+encodeURIComponent(sub.imsi),{method:'PUT',headers:h,body:JSON.stringify(sub)})}
    closeModal();load();
  }catch(e){alert('Error: '+e.message)}
}

async function deleteSub(imsi){
  if(!confirm('Delete subscriber '+imsi+'?'))return;
  try{await api(API+'/'+encodeURIComponent(imsi),{method:'DELETE'});load()}catch(e){alert('Error: '+e.message)}
}

load();
</script>
</body>
</html>
"##;

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

#[tokio::main]
async fn main() -> Result<()> {
    env_logger::init();
    let args = Args::parse();

    log::info!("Starting NextGCore WebUI on {}:{}", args.listen, args.port);

    // #1871: --insecure-dev is a dev-profile flag; production refuses it before
    // anything else is resolved.
    check_insecure_dev_allowed(&args, SbiProfile::resolve())?;

    // Issue #118: resolve credentials BEFORE binding, so an unauthenticated
    // provisioning API never reaches the point of accepting a connection.
    let api_token = resolve_api_token(&args)?;
    let tls = resolve_tls(&args)?;

    let state: SharedState = Arc::new(AppState::new(args.db_uri, args.db_name, api_token));

    let app = build_router(state);

    let addr: SocketAddr = format!("{}:{}", args.listen, args.port)
        .parse()
        .context("invalid listen address")?;

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .context("bind failed")?;

    match tls {
        Some(acceptor) => {
            log::info!("WebUI available at https://{addr}");
            serve_tls(listener, acceptor, app).await
        }
        None => {
            log::warn!(
                "INSECURE: serving the subscriber provisioning API over PLAINTEXT HTTP at \
                 http://{addr} (--insecure-dev). Key material and credentials cross the \
                 network in the clear."
            );
            axum::serve(listener, app).await.context("server error")
        }
    }
}

/// Build the provisioning router.
///
/// Split out of `main` so tests can drive the REAL router — including the auth
/// layer — instead of asserting against a hand-rolled copy of it.
///
/// Issue #118: `require_api_token` is layered on the `/api` routes only. `/` is
/// the dashboard shell, which carries no subscriber data and fetches everything
/// through `/api` with the operator's token.
fn build_router(state: SharedState) -> Router {
    let api = Router::new()
        .route(
            "/api/subscribers",
            get(list_subscribers).post(create_subscriber),
        )
        .route("/api/subscribers/count", get(subscriber_count))
        .route(
            "/api/subscribers/:imsi",
            get(get_subscriber)
                .put(update_subscriber)
                .delete(delete_subscriber),
        )
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            require_api_token,
        ));

    Router::new()
        .route("/", get(serve_dashboard))
        .merge(api)
        // Issue #118: credentialed, so the previous `permissive()` (which allows
        // any origin) must not stay — a permissive CORS policy on a
        // token-authenticated provisioning API invites a hostile page to drive it
        // with a token the browser holds. Same-origin only; the dashboard this
        // binary serves is same-origin by construction.
        .layer(CorsLayer::new())
        .with_state(state)
}

/// Build a TLS acceptor, or `None` for `--insecure-dev`.
///
/// TS 33.117 §4.2.5.1: authentication material must not cross the network in
/// cleartext. Startup fails when TLS is neither configured nor explicitly waived,
/// and fails when only one of cert/key is given — a half-configured TLS setup
/// silently falling back to plaintext is exactly the outcome to avoid.
fn resolve_tls(args: &Args) -> Result<Option<tokio_rustls::TlsAcceptor>> {
    match (&args.tls_cert, &args.tls_key) {
        (Some(cert), Some(key)) => Ok(Some(build_tls_acceptor(cert, key)?)),
        (None, None) if args.insecure_dev => Ok(None),
        (None, None) => anyhow::bail!(
            "refusing to start: the subscriber provisioning API would serve key material \
             over plaintext HTTP. Supply --tls-cert and --tls-key, or pass --insecure-dev \
             for local development only."
        ),
        (Some(_), None) => anyhow::bail!("--tls-cert given without --tls-key"),
        (None, Some(_)) => anyhow::bail!("--tls-key given without --tls-cert"),
    }
}

/// Load a PEM certificate chain and private key into a rustls acceptor.
fn build_tls_acceptor(cert_path: &str, key_path: &str) -> Result<tokio_rustls::TlsAcceptor> {
    let cert_pem = std::fs::read(cert_path)
        .with_context(|| format!("failed to read --tls-cert {cert_path}"))?;
    let certs = rustls_pemfile::certs(&mut cert_pem.as_slice())
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("failed to parse certificates from {cert_path}"))?;
    if certs.is_empty() {
        anyhow::bail!("no certificates found in {cert_path}");
    }

    let key_pem =
        std::fs::read(key_path).with_context(|| format!("failed to read --tls-key {key_path}"))?;
    let key = rustls_pemfile::private_key(&mut key_pem.as_slice())
        .with_context(|| format!("failed to parse a private key from {key_path}"))?
        .with_context(|| format!("no private key found in {key_path}"))?;

    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("invalid TLS certificate/key pair")?;
    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(config)))
}

/// Serve the router over TLS.
///
/// Hand-rolled because `axum::serve` takes a plaintext listener; this mirrors the
/// accept loop `nextgcore-sbi`'s server uses. A handshake failure is logged and
/// the connection dropped — one bad client must not take the listener down.
async fn serve_tls(
    listener: tokio::net::TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
    app: Router,
) -> Result<()> {
    let failed_accepts = Arc::new(nextgcore_sbi::failed_accepts::FailedAccepts::default());
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(e) => {
                log::warn!("accept failed: {e}");
                continue;
            }
        };
        let acceptor = acceptor.clone();
        let service = app.clone();
        let failed_accepts = failed_accepts.clone();
        tokio::spawn(async move {
            let tls_stream = match acceptor.accept(stream).await {
                Ok(s) => s,
                Err(e) => {
                    failed_accepts.log("webui", peer, &e);
                    return;
                }
            };
            let io = hyper_util::rt::TokioIo::new(tls_stream);
            if let Err(e) =
                hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new())
                    .serve_connection_with_upgrades(
                        io,
                        hyper_util::service::TowerToHyperService::new(service),
                    )
                    .await
            {
                log::debug!("connection from {peer} ended: {e}");
            }
        });
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod dashboard_tests;

#[cfg(test)]
mod tests {
    use super::*;

    /// #3878: the IMSI is the last segment, without the `imsi-` that marks it elsewhere.
    #[test]
    fn a_logged_path_does_not_have_the_imsi_3878() {
        for (path, logged) in [
            (
                "/api/subscribers/999700000000001",
                "/api/subscribers/<redacted>",
            ),
            (
                "/api/subscribers/999700000000001/x",
                "/api/subscribers/<redacted>",
            ),
            ("/api/subscribers/count", "/api/subscribers/count"),
            ("/api/subscribers", "/api/subscribers"),
        ] {
            assert_eq!(logged_path(path), logged);
        }
    }

    fn body(sub: &Subscriber) -> Result<Json<Document>, JsonRejection> {
        Ok(Json(mongodb::bson::to_document(sub).unwrap()))
    }

    fn good_subscriber() -> Subscriber {
        Subscriber {
            imsi: "999700000000001".to_string(),
            msisdn: None,
            security: SecurityContext {
                k: "465B5CE8B199B49FAA5F0A2EE238A6BC".to_string(),
                opc: "E8ED289DEBA952E4283B54E88E6D834D".to_string(),
                op: String::new(),
                amf: Some("8000".to_string()),
                sqn: Some(0),
            },
            ambr: None,
            slice: Some(vec![]),
        }
    }

    /// The defect this issue is about: `$inc`/`$bit` are numeric-only Mongo
    /// operators, so `sqn` must land in BSON as an Int64. While it was a
    /// String the maintenance path errored and SQN_HE could never advance.
    #[test]
    fn sqn_serialises_as_bson_int64() {
        let mut sub = good_subscriber();
        sub.security.sqn = Some(42);
        let doc = mongodb::bson::to_document(&sub).expect("serialize");
        let security = doc.get_document("security").expect("security subdoc");
        match security.get("sqn") {
            Some(Bson::Int64(v)) => assert_eq!(*v, 42),
            other => panic!("sqn must serialise to BSON Int64, got {other:?}"),
        }
    }

    /// nextgcore-dbi reads the field with `get_i64`, so that exact call must
    /// succeed against what we write.
    #[test]
    fn stored_sqn_is_readable_via_get_i64() {
        let mut sub = good_subscriber();
        sub.security.sqn = Some(1_234_567);
        let doc = mongodb::bson::to_document(&sub).expect("serialize");
        let security = doc.get_document("security").expect("security subdoc");
        assert_eq!(security.get_i64("sqn").expect("get_i64"), 1_234_567);
    }

    /// Documents written by the previous build hold a String. They must still
    /// load: refusing them would turn a legacy record into a failed read.
    #[test]
    fn legacy_string_sqn_deserialises() {
        let legacy = doc! {
            "imsi": "999700000000001",
            "security": {
                "k": "465B5CE8B199B49FAA5F0A2EE238A6BC",
                "opc": "E8ED289DEBA952E4283B54E88E6D834D",
                "amf": "8000",
                "sqn": "42",
            },
        };
        let sub = stored_subscriber(&legacy).expect("legacy doc must load");
        assert_eq!(sub.security.sqn, Some(42));
    }

    #[test]
    fn int64_and_absent_sqn_deserialise() {
        let with_i64 = doc! {
            "imsi": "999700000000001",
            "security": {
                "k": "465B5CE8B199B49FAA5F0A2EE238A6BC",
                "opc": "E8ED289DEBA952E4283B54E88E6D834D",
                "amf": "8000",
                "sqn": 99_i64,
            },
        };
        let sub = stored_subscriber(&with_i64).expect("int64 doc");
        assert_eq!(sub.security.sqn, Some(99));

        let absent = doc! {
            "imsi": "999700000000001",
            "security": {
                "k": "465B5CE8B199B49FAA5F0A2EE238A6BC",
                "opc": "E8ED289DEBA952E4283B54E88E6D834D",
                "amf": "8000",
            },
        };
        let sub = stored_subscriber(&absent).expect("absent sqn defaults");
        assert_eq!(sub.security.sqn, None);
    }

    /// An empty legacy string is "unset", not an error.
    #[test]
    fn empty_string_sqn_is_none() {
        let d = doc! {
            "imsi": "999700000000001",
            "security": {
                "k": "465B5CE8B199B49FAA5F0A2EE238A6BC",
                "opc": "E8ED289DEBA952E4283B54E88E6D834D",
                "amf": "8000",
                "sqn": "",
            },
        };
        let sub = stored_subscriber(&d).expect("empty string sqn");
        assert_eq!(sub.security.sqn, None);
    }

    /// A non-numeric string has no sensible reading, so it must not be
    /// silently coerced to 0 -- that would hide corruption.
    #[test]
    fn non_numeric_string_sqn_is_rejected() {
        let d = doc! {
            "imsi": "999700000000001",
            "security": {
                "k": "465B5CE8B199B49FAA5F0A2EE238A6BC",
                "opc": "E8ED289DEBA952E4283B54E88E6D834D",
                "amf": "8000",
                "sqn": "not-a-number",
            },
        };
        let read = requested_subscriber(d.clone());
        assert_eq!(read.unwrap_err(), "security.sqn must be an integer");
        // A record that has one is still shown, without an SQN.
        assert_eq!(stored_subscriber(&d).unwrap().security.sqn, None);
    }

    /// The WebUI and the UDR must agree on which database holds subscribers.
    /// These drifted before: the WebUI defaulted to "open5gs" while dbi and the
    /// seed script used "nextgcore", so provisioning silently went nowhere.
    #[test]
    fn default_db_name_matches_dbi_fallback() {
        assert_eq!(DEFAULT_DB_NAME, "nextgcore");
        assert_eq!(
            DEFAULT_DB_NAME,
            nextgcore_dbi::types::NEXTGCORE_DEFAULT_DB_NAME
        );
        let args = Args::parse_from(["nextgcore-webui"]);
        assert_eq!(
            args.db_name,
            nextgcore_dbi::types::NEXTGCORE_DEFAULT_DB_NAME
        );
    }

    #[test]
    fn validation_accepts_a_good_subscriber() {
        assert!(validate_subscriber(&good_subscriber()).is_ok());
    }

    #[test]
    fn validation_rejects_malformed_imsi() {
        let mut sub = good_subscriber();
        sub.imsi = "9997".to_string();
        assert!(validate_subscriber(&sub).is_err(), "4-digit imsi");

        sub.imsi = "9997000000000012345".to_string();
        assert!(validate_subscriber(&sub).is_err(), "19-digit imsi");

        sub.imsi = "99970000000000X".to_string();
        assert!(validate_subscriber(&sub).is_err(), "non-digit imsi");
    }

    /// The case that motivated this: a mistyped key used to be persisted with
    /// the bad pairs dropped, and authentication then failed with no clue why.
    #[test]
    fn validation_rejects_malformed_key() {
        let mut sub = good_subscriber();
        sub.security.k = "465B5CE8B199B49FAA5F0A2EE238A6B".to_string(); // 31 chars
        assert!(validate_subscriber(&sub).is_err(), "31-char k");

        sub.security.k = "465B5CE8B199B49FAA5F0A2EE238A6ZZ".to_string(); // non-hex
        assert!(validate_subscriber(&sub).is_err(), "non-hex k");
    }

    #[test]
    fn validation_rejects_malformed_amf_and_requires_a_key_material() {
        let mut sub = good_subscriber();
        sub.security.amf = Some("800".to_string());
        assert!(validate_subscriber(&sub).is_err(), "3-char amf");

        let mut sub = good_subscriber();
        sub.security.opc = String::new();
        sub.security.op = String::new();
        assert!(
            validate_subscriber(&sub).is_err(),
            "neither opc nor op supplied"
        );
    }

    #[test]
    fn validation_bounds_sqn_to_48_bits() {
        let mut sub = good_subscriber();
        sub.security.sqn = Some(nextgcore_dbi::types::NEXTGCORE_MAX_SQN as i64);
        assert!(validate_subscriber(&sub).is_ok(), "max 48-bit sqn is valid");

        sub.security.sqn = Some(nextgcore_dbi::types::NEXTGCORE_MAX_SQN as i64 + 1);
        assert!(validate_subscriber(&sub).is_err(), "sqn beyond 48 bits");

        sub.security.sqn = Some(-1);
        assert!(validate_subscriber(&sub).is_err(), "negative sqn");
    }

    #[test]
    fn validation_rejects_malformed_slice_sd() {
        let mut sub = good_subscriber();
        sub.slice = Some(vec![doc! { "sst": 1, "sd": "ZZZZZZ" }]);
        assert!(validate_subscriber(&sub).is_err(), "non-hex sd");
    }

    // =====================================================================
    // Issue #118: key material must never leave over the API, and /api must
    // be authenticated.
    // =====================================================================

    /// **The core #118 assertion.** The read projection cannot carry key
    /// material — asserted on the VALUES, not just the field names, so a nested
    /// or renamed leak is caught too.
    #[test]
    fn read_projection_never_carries_key_material() {
        let sub = good_subscriber();
        let k = sub.security.k.clone();
        let opc = sub.security.opc.clone();

        let json = serde_json::to_string(&SubscriberView::from(&sub)).expect("serialize view");

        // The values themselves must be absent. This is the assertion that
        // matters: field names can be renamed, the secret cannot be un-leaked.
        assert!(
            !json.contains(&k),
            "the permanent key K must not appear in an API response: {json}"
        );
        assert!(
            !json.contains(&opc),
            "OPc must not appear in an API response: {json}"
        );
        // Field names too, so a client cannot come to depend on them.
        for field in ["\"k\"", "\"opc\"", "\"op\""] {
            assert!(
                !json.contains(field),
                "{field} must not be a member of the API response: {json}"
            );
        }

        // What an operator legitimately still gets.
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
        assert_eq!(parsed["imsi"], serde_json::json!(sub.imsi));
        assert_eq!(
            parsed["security"]["amf"],
            serde_json::json!(sub.security.amf)
        );
        assert_eq!(
            parsed["security"]["key_provisioned"],
            serde_json::json!(true),
            "provisioned-or-not is reported without revealing the value"
        );

        // A subscriber with no key reports so rather than lying.
        let mut keyless = good_subscriber();
        keyless.security.k = String::new();
        let json = serde_json::to_string(&SubscriberView::from(&keyless)).expect("serialize");
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
        assert_eq!(
            parsed["security"]["key_provisioned"],
            serde_json::json!(false)
        );
    }

    /// **The assertion that actually guards the API surface.** The projection
    /// test above checks the TYPE; this checks the BYTES the handlers put on the
    /// wire, via the single builders every read path goes through. Reverting a
    /// handler to `Json(sub)` therefore fails a test rather than passing silently.
    #[tokio::test]
    async fn api_response_bytes_never_contain_key_material() {
        let sub = good_subscriber();
        let k = sub.security.k.clone();
        let opc = sub.security.opc.clone();

        async fn body_of(response: Response) -> String {
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .expect("read body");
            String::from_utf8(bytes.to_vec()).expect("utf-8 body")
        }

        for (label, body) in [
            ("single", body_of(subscriber_response(&sub)).await),
            (
                "list",
                body_of(subscriber_list_response(std::slice::from_ref(&sub))).await,
            ),
        ] {
            assert!(
                !body.contains(&k),
                "the {label} response body must not contain K: {body}"
            );
            assert!(
                !body.contains(&opc),
                "the {label} response body must not contain OPc: {body}"
            );
            // ...and it is still a useful response.
            assert!(
                body.contains(&sub.imsi),
                "the {label} response must still identify the subscriber"
            );
            assert!(
                body.contains("key_provisioned"),
                "the {label} response should report provisioning state"
            );
        }
    }

    /// The `Subscriber` model itself must KEEP serialising key material — that is
    /// the MongoDB write path. This pins why the fix is a separate projection type
    /// rather than `#[serde(skip_serializing)]` on `SecurityContext`, which would
    /// have broken provisioning.
    #[test]
    fn the_db_model_still_serialises_key_material() {
        let sub = good_subscriber();
        let json = serde_json::to_string(&sub).expect("serialize model");
        assert!(
            json.contains(&sub.security.k),
            "the DB write path must still carry K, or provisioning cannot work"
        );
    }

    /// Issue #118: startup fails closed. An unauthenticated or plaintext
    /// provisioning API must not be reachable because a flag was forgotten.
    #[test]
    fn startup_refuses_to_run_insecure_by_default() {
        let base = || Args {
            db_uri: "mongodb://localhost:27017".to_string(),
            db_name: "nextgcore".to_string(),
            port: 3000,
            listen: "127.0.0.1".to_string(),
            api_token_file: None,
            tls_cert: None,
            tls_key: None,
            insecure_dev: false,
        };

        // The default listen address is loopback, not every interface.
        let parsed = Args::parse_from(["nextgcore-webui"]);
        assert_eq!(
            parsed.listen, "127.0.0.1",
            "the provisioning listener must not default to 0.0.0.0"
        );
        assert!(!parsed.insecure_dev, "insecure mode must be opt-in");

        // No token and no --insecure-dev → refuse to start.
        assert!(
            resolve_api_token(&base()).is_err(),
            "a missing API token must be a startup failure, not an open API"
        );
        // No TLS and no --insecure-dev → refuse to start.
        assert!(
            resolve_tls(&base()).is_err(),
            "missing TLS must be a startup failure"
        );

        // --insecure-dev is the ONLY way to get there.
        let mut dev = base();
        dev.insecure_dev = true;
        // #1871: and only under the dev SBI profile.
        assert!(check_insecure_dev_allowed(&dev, SbiProfile::Dev).is_ok());
        assert!(matches!(resolve_api_token(&dev), Ok(None)));
        assert!(matches!(resolve_tls(&dev), Ok(None)));

        // Half-configured TLS must not silently fall back to plaintext.
        let mut half = base();
        half.tls_cert = Some("/nonexistent/cert.pem".to_string());
        assert!(resolve_tls(&half).is_err(), "cert without key must fail");
        let mut half = base();
        half.tls_key = Some("/nonexistent/key.pem".to_string());
        assert!(resolve_tls(&half).is_err(), "key without cert must fail");

        // A placeholder-length token is not a credential.
        let dir = std::env::temp_dir();
        let short = dir.join(format!("ngc-webui-short-{}", std::process::id()));
        std::fs::write(&short, "secret").expect("write");
        let mut args = base();
        args.api_token_file = Some(short.to_string_lossy().into_owned());
        assert!(
            resolve_api_token(&args).is_err(),
            "a 6-character token must be rejected"
        );

        // A real token is accepted, and a trailing newline is not part of it.
        let good = dir.join(format!("ngc-webui-good-{}", std::process::id()));
        std::fs::write(&good, "0123456789abcdef0123456789abcdef\n").expect("write");
        let mut args = base();
        args.api_token_file = Some(good.to_string_lossy().into_owned());
        assert_eq!(
            resolve_api_token(&args).expect("valid token").as_deref(),
            Some("0123456789abcdef0123456789abcdef"),
        );

        let _ = std::fs::remove_file(short);
        let _ = std::fs::remove_file(good);
    }

    /// Constant-time comparison still has to be a CORRECT comparison.
    #[test]
    fn secret_eq_matches_only_equal_secrets() {
        assert!(secret_eq("0123456789abcdef", "0123456789abcdef"));
        assert!(!secret_eq("0123456789abcdef", "0123456789abcdee"));
        assert!(!secret_eq("0123456789abcdef", "0123456789abcde"));
        assert!(!secret_eq("", "x"));
        assert!(secret_eq("", ""));
    }

    // ── the auth layer, driven through the REAL router ────────────────────
    //
    // The 401 is produced by middleware BEFORE any handler runs, so these need
    // no MongoDB — which is exactly why the unauthenticated case is assertable
    // in CI while the DB-backed happy path is not.

    /// Send a raw HTTP/1.1 request and return the status line. Raw TCP rather
    /// than an HTTP client so no new dependency is added for two tests.
    fn http_status(port: u16, request: &str) -> String {
        use std::io::{Read, Write};
        let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
        stream.write_all(request.as_bytes()).expect("write");
        stream.flush().expect("flush");
        let mut buf = Vec::new();
        // Connection: close, so read_to_end terminates.
        let _ = stream.read_to_end(&mut buf);
        String::from_utf8_lossy(&buf)
            .lines()
            .next()
            .unwrap_or_default()
            .to_string()
    }

    const TEST_TOKEN: &str = "0123456789abcdef0123456789abcdef";

    async fn serve_test_router(api_token: Option<String>) -> u16 {
        // Port 1 so any handler that DID run cannot reach a real database,
        // with the selection timeouts bounded, to keep the test short.
        let uri = "mongodb://127.0.0.1:1/?serverSelectionTimeoutMS=150&connectTimeoutMS=150";
        serve_test_router_at(uri.to_string(), api_token).await
    }

    async fn serve_test_router_at(db_uri: String, api_token: Option<String>) -> u16 {
        let db_name = "nextgcore-test".to_string();
        let state: SharedState = Arc::new(AppState::new(db_uri, db_name, api_token));
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let app = build_router(state);
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        // Let the accept loop reach the await point.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        port
    }

    /// #2930: a create or update that was done can be repeated: no second subscriber, and an
    /// update that changes nothing any more still finds its subscriber. The time limit is
    /// for each call to the store, not for the request.
    #[tokio::test]
    async fn a_write_without_an_answer_can_be_repeated_2930() {
        use nextgcore_dbi::mongodb::bson::doc;
        let created = std::sync::atomic::AtomicBool::new(false);
        let store = nextgcore_dbi::fake_mongo::FakeMongo::start(move |command| {
            let updates = command.get_array("updates").ok()?;
            let update = updates[0].as_document()?;
            let n = i32::from(created.load(std::sync::atomic::Ordering::SeqCst));
            if n == 0 && update.get_bool("upsert") == Ok(true) {
                created.store(true, std::sync::atomic::Ordering::SeqCst);
                let id = doc! { "index": 0, "_id": 1 };
                return Some(doc! { "ok": 1, "n": 1, "nModified": 0, "upserted": [id] });
            }
            Some(doc! { "ok": 1, "n": n, "nModified": 0 })
        });
        let state: SharedState = Arc::new(AppState::new(
            store.uri("socketTimeoutMS=300"),
            "nextgcore-test".to_string(),
            None,
        ));
        let create = || create_subscriber(State(state.clone()), body(&good_subscriber()));
        let delay = std::time::Duration::from_millis;
        store.answer_after(delay(250));
        let started = std::time::Instant::now();
        assert_eq!(create().await.status(), StatusCode::CREATED);
        assert!(started.elapsed() >= delay(500), "the limit is per call");
        store.answer_after(delay(0));
        assert_eq!(create().await.status(), StatusCode::CONFLICT);
        let imsi = good_subscriber().imsi;
        let update = update_subscriber(State(state.clone()), Path(imsi), body(&good_subscriber()));
        assert_eq!(update.await.status(), StatusCode::OK);
        let writes = store.commands();
        let of_db = |c: &&mongodb::bson::Document| c.get_str("$db") == Ok("nextgcore-test");
        let writes: Vec<_> = writes.iter().filter(of_db).collect();
        assert_eq!(writes.len(), 3);
        for create in &writes[..2] {
            let update = create.get_array("updates").unwrap()[0].as_document();
            let operators = update.unwrap().get_document("u").unwrap().keys();
            // The second one changes nothing of what is there.
            assert_eq!(operators.collect::<Vec<_>>(), ["$setOnInsert"]);
        }
        // #2657: the update leaves what it does not know, in `security` too.
        let update = writes[2].get_array("updates").unwrap()[0].as_document();
        let change = update.unwrap().get_document("u").unwrap();
        assert_eq!(change.keys().collect::<Vec<_>>(), ["$set", "$unset"]);
        // An OP from before does not stay beside the OPc of the update.
        assert_eq!(
            change.get_document("$unset"),
            Ok(&doc! { "security.op": "" })
        );
        let set = change.get_document("$set").unwrap();
        assert!(!set.contains_key("security"), "{set:?}");
        assert!(set.contains_key("security.k") && set.contains_key("security.sqn"));
        assert!(set.contains_key("slice") && !set.contains_key("security.nswoAllowed"));
        let known = doc! { "k": "old", "nswoAllowed": true, "other": 7 };
        let mut record = doc! { "security": known, "unknown": "kept", "slice": [] };
        for (path, value) in set.clone() {
            match path.split_once('.') {
                Some((outer, member)) => {
                    let outer = record.get_document_mut(outer).unwrap();
                    outer.insert(member, value);
                }
                None => {
                    record.insert(path, value);
                }
            }
        }
        let security = record.get_document("security").unwrap();
        assert_eq!(security.get("k"), set.get("security.k"));
        assert!(security.get_bool("nswoAllowed").unwrap());
        assert_eq!(security.get_i32("other"), Ok(7));
        assert_eq!(record.get_str("unknown"), Ok("kept"));
    }

    /// #2930: a store that hangs gives an error in time, which for a write says that the
    /// result is not known.
    #[tokio::test]
    async fn a_hanging_store_is_an_error_in_time_2930() {
        let store = nextgcore_dbi::fake_mongo::FakeMongo::start(|command| {
            if command.contains_key("update") {
                std::thread::sleep(std::time::Duration::from_secs(60));
            }
            None
        });
        let state: SharedState = Arc::new(AppState::new(
            store.uri("socketTimeoutMS=300"),
            "nextgcore-test".to_string(),
            None,
        ));
        let started = std::time::Instant::now();
        let answer = create_subscriber(State(state), body(&good_subscriber())).await;
        assert!(started.elapsed() < std::time::Duration::from_secs(3));
        assert_eq!(answer.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(answer.into_body(), 4096)
            .await
            .unwrap();
        let body = String::from_utf8_lossy(&body);
        assert!(body.contains("may have been done"), "{body}");
    }

    /// #3165: with a store that takes connections and never answers, the dashboard is still
    /// served, by the one thread of this runtime, and a request for data gets 503 in time.
    /// Requests use one client, also after the store worked again.
    #[tokio::test]
    async fn a_store_that_never_answers_stops_only_the_data_3165() {
        let store = nextgcore_dbi::fake_mongo::FakeMongo::start(|command| {
            let name = command.keys().next()?;
            (name == "count").then(|| nextgcore_dbi::mongodb::bson::doc! { "ok": 1, "n": 7 })
        });
        let options = "socketTimeoutMS=600&serverSelectionTimeoutMS=600";
        let port = serve_test_router_at(store.uri(options), None).await;
        let get = |path: &'static str| {
            let request = format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            tokio::task::spawn_blocking(move || http_status(port, &request))
        };
        let many = |path: &'static str| (0..20).map(|_| get(path)).collect::<Vec<_>>();

        // At the first connection, then with a client.
        for connected in [false, true] {
            store.be_silent(true);
            let started = std::time::Instant::now();
            let data = many("/api/subscribers/count");
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            let page = get("/").await.expect("a status");
            assert!(page.contains("200"), "{page}");
            assert!(data.iter().all(|d| !d.is_finished()), "the page came first");
            for data in data {
                let status = data.await.expect("a status");
                assert!(status.contains("503"), "{connected}: {status}");
            }
            assert!(started.elapsed() < std::time::Duration::from_secs(4));

            store.be_silent(false);
            let status = get("/api/subscribers/count").await.expect("a status");
            assert!(status.contains("200"), "{connected}: {status}");
        }
        let pings = || {
            let commands = store.commands();
            commands.iter().filter(|c| c.contains_key("ping")).count()
        };
        let before = pings();
        for data in many("/api/subscribers/count") {
            assert!(data.await.expect("a status").contains("200"));
        }
        assert_eq!(pings(), before, "no new client");
    }

    /// Only a store that is away gives 503.
    #[tokio::test]
    async fn an_error_of_the_store_is_no_503_3165() {
        let store = nextgcore_dbi::fake_mongo::FakeMongo::start(|_| {
            let error = nextgcore_dbi::mongodb::bson::doc! {
                "ok": 0, "code": 13, "codeName": "Unauthorized", "errmsg": "not authorized",
            };
            Some(error)
        });
        for (uri, expected) in [
            (store.uri(""), StatusCode::INTERNAL_SERVER_ERROR),
            ("not a URI".into(), StatusCode::INTERNAL_SERVER_ERROR),
            (String::new(), StatusCode::INTERNAL_SERVER_ERROR),
            (
                "mongodb://127.0.0.1:1/?serverSelectionTimeoutMS=150".into(),
                StatusCode::SERVICE_UNAVAILABLE,
            ),
        ] {
            let state: SharedState = Arc::new(AppState::new(uri, "test".into(), None));
            let answer = subscriber_count(State(state.clone())).await;
            assert_eq!(answer.status(), expected);
            // An update without a key reads the stored one first.
            let mut sub = good_subscriber();
            sub.security.k.clear();
            let update = update_subscriber(State(state), Path(sub.imsi.clone()), body(&sub));
            assert_eq!(update.await.status(), expected);
        }
    }

    /// **Acceptance criterion 1.** Every `/api/subscribers*` route rejects a
    /// request with no valid credential — including the write verbs, which is
    /// where an unauthenticated caller could otherwise overwrite key material.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unauthenticated_api_requests_are_rejected() {
        let port = serve_test_router(Some(TEST_TOKEN.to_string())).await;

        let cases = [
            "GET /api/subscribers",
            "GET /api/subscribers/count",
            "GET /api/subscribers/001010000000001",
            "POST /api/subscribers",
            "PUT /api/subscribers/001010000000001",
            "DELETE /api/subscribers/001010000000001",
        ];
        for case in cases {
            let request =
                format!("{case} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            let status = http_status(port, &request);
            assert!(
                status.contains("401"),
                "{case} without a token must be 401, got {status:?}"
            );
        }

        // A wrong token is equally rejected...
        let status = http_status(
            port,
            "GET /api/subscribers HTTP/1.1\r\nHost: localhost\r\n\
             Authorization: Bearer wrong-token-wrong-token\r\nConnection: close\r\n\r\n",
        );
        assert!(
            status.contains("401"),
            "a wrong token must be 401: {status:?}"
        );

        // ...as is a non-Bearer scheme carrying the right secret.
        let status = http_status(
            port,
            &format!(
                "GET /api/subscribers HTTP/1.1\r\nHost: localhost\r\n\
                 Authorization: Basic {TEST_TOKEN}\r\nConnection: close\r\n\r\n"
            ),
        );
        assert!(
            status.contains("401"),
            "only the Bearer scheme is accepted: {status:?}"
        );

        // The CORRECT token passes the gate. It then fails at the unreachable
        // database (500), which is the proof it got past authentication — the
        // point is that it is NOT 401.
        let status = http_status(
            port,
            &format!(
                "GET /api/subscribers HTTP/1.1\r\nHost: localhost\r\n\
                 Authorization: Bearer {TEST_TOKEN}\r\nConnection: close\r\n\r\n"
            ),
        );
        assert!(
            !status.contains("401"),
            "the correct token must pass the auth layer, got {status:?}"
        );
    }

    /// The dashboard shell stays reachable without a token — it carries no
    /// subscriber data and fetches everything through the authenticated `/api`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dashboard_shell_is_not_behind_the_api_token() {
        let port = serve_test_router(Some(TEST_TOKEN.to_string())).await;
        let status = http_status(
            port,
            "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        assert!(
            status.contains("200"),
            "the dashboard shell must still load, got {status:?}"
        );
    }

    /// The embedded dashboard must not have been left reading fields the API no
    /// longer returns, and must send the token on every call it makes.
    #[test]
    fn dashboard_matches_the_projected_api_shape() {
        let html = DASHBOARD_HTML;

        // It used to render `s.security.k.substring(0,8)` and prefill the edit
        // form from `s.security.k`, both of which would now throw on an undefined
        // field. Matched precisely: a bare `s.security.k` prefix-matches the
        // legitimate `s.security.key_provisioned`.
        assert!(
            !html.contains("s.security.k.substring"),
            "the dashboard must not render security.k -- the API no longer returns it"
        );
        assert!(
            !html.contains("value=s.security.k;"),
            "the edit form must not prefill K from the API response"
        );
        assert!(
            !html.contains("s.security.opc"),
            "the dashboard must not read security.opc"
        );
        assert!(
            html.contains("key_provisioned"),
            "the dashboard should show whether a key is provisioned"
        );

        // Every API call goes through the token-attaching helper, so none can
        // silently regress to a bare fetch of /api.
        assert!(
            !html.contains("fetch(API"),
            "API calls must go through api(), which attaches the bearer token"
        );
        assert!(html.contains("'Authorization':'Bearer '+apiToken()"));
    }

    /// #1871: `--insecure-dev` is refused under the production SBI profile, which
    /// an unset `NEXTGCORE_SBI_PROFILE` resolves to; dev allows it, and a secure
    /// start is unaffected by the profile.
    #[test]
    fn insecure_dev_is_refused_under_the_production_profile_1871() {
        let args = |insecure_dev| Args {
            db_uri: "mongodb://localhost:27017".to_string(),
            db_name: "nextgcore".to_string(),
            port: 3000,
            listen: "127.0.0.1".to_string(),
            api_token_file: None,
            tls_cert: Some("/tls/webui.crt".to_string()),
            tls_key: Some("/tls/webui.key".to_string()),
            insecure_dev,
        };
        let unset = SbiProfile::from_env_value(None);
        assert_eq!(unset, SbiProfile::Production);
        let err = check_insecure_dev_allowed(&args(true), unset).unwrap_err();
        assert!(err.to_string().contains("--insecure-dev"), "{err}");
        assert!(check_insecure_dev_allowed(&args(true), SbiProfile::Production).is_err());
        assert!(check_insecure_dev_allowed(&args(true), SbiProfile::Dev).is_ok());
        assert!(check_insecure_dev_allowed(&args(false), SbiProfile::Production).is_ok());
    }
}

/// Issue #118: CI-enforced guards on the **shipped artefacts outside this crate**
/// — the legacy Node UI and the MongoDB init script.
///
/// WHY THESE ARE SOURCE-LEVEL ASSERTIONS. `webui/` has no test framework (no
/// `devDependencies`, no `test` script) and the CI workflow never installs Node or
/// runs anything under `webui/`, so a Node unit test would not be executed by any
/// gate. `cargo test --workspace` IS the gate, so these run there.
///
/// For a "this credential must not exist in the shipped artefact" property that is
/// arguably the better shape anyway: the risk is a default credential coming BACK,
/// and grepping the artefact catches that whether or not a server can be booted in
/// CI. What they cannot do is prove runtime behaviour — see the issue notes.
#[cfg(test)]
mod shipped_artefact_guards {
    /// Repository root, from this crate's manifest directory
    /// (`<root>/src/bins/nextgcore-webui`).
    fn repo_root() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(3)
            .expect("crate is at <root>/src/bins/nextgcore-webui")
            .to_path_buf()
    }

    fn read(relative: &str) -> String {
        let path = repo_root().join(relative);
        std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()))
    }

    /// Read a JS file with comments stripped.
    ///
    /// These guards assert that dangerous *code* is absent, so they must not trip
    /// over prose that names the very pattern being forbidden — the comments
    /// explaining why `change-me` was removed necessarily contain the literal.
    /// Stripping is deliberately naive (no string-literal awareness); a false PASS
    /// is impossible, because stripping only ever removes text the assertions are
    /// searching for.
    fn read_code(relative: &str) -> String {
        let source = read(relative);
        let mut out = String::with_capacity(source.len());
        let mut rest = source.as_str();
        while let Some(start) = rest.find("/*") {
            out.push_str(&rest[..start]);
            match rest[start + 2..].find("*/") {
                Some(end) => rest = &rest[start + 2 + end + 2..],
                None => {
                    rest = "";
                    break;
                }
            }
        }
        out.push_str(rest);
        out.lines()
            .map(strip_line_comment)
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Truncate a line at its `//` comment, ignoring the `//` of a URL scheme.
    ///
    /// `mongodb://127.0.0.1/nextgcore` is code, not a comment — a naive
    /// `find("//")` cut the line at the scheme separator and made the guards read
    /// an empty DB_URI.
    fn strip_line_comment(line: &str) -> &str {
        let bytes = line.as_bytes();
        let mut i = 0;
        while i + 1 < bytes.len() {
            if bytes[i] == b'/' && bytes[i + 1] == b'/' {
                // `://` is a scheme separator, not a comment.
                if i > 0 && bytes[i - 1] == b':' {
                    i += 2;
                    continue;
                }
                return &line[..i];
            }
            i += 1;
        }
        line
    }

    /// No predefined credential may ship (TS 33.117 §4.2.3.4.2.2,
    /// TR 33.926 §5.3.6.8). The `admin`/`1423` account used to be created
    /// unconditionally by the Mongo init script — which the shipped
    /// docker-compose stack mounts — and again by a dev-mode auto-register.
    #[test]
    fn no_default_admin_credential_is_shipped() {
        let mongo_init = read_code("docs/assets/webui/mongo-init.js");
        // The bcrypt hash of "1423" that used to be inserted.
        assert!(
            !mongo_init.contains("$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"),
            "mongo-init.js must not seed a default admin password hash"
        );
        assert!(
            !mongo_init.contains("db.accounts.insertOne"),
            "mongo-init.js must not insert any account; the first admin is an \
             explicit provisioning step"
        );

        // #692: the Kind manifests and the Helm chart run their own copy of the
        // init script, and kept seeding the account after #118 removed it here.
        for manifest in [
            "k8s/manifests/mongodb-init.yaml",
            "deploy/helm/nextgcore/templates/mongodb-init.yaml",
        ] {
            let text = read(manifest);
            assert!(
                !text.contains("$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"),
                "{manifest} must not seed the default admin password hash"
            );
            for write in [
                "db.accounts.insert",
                "db.accounts.updateOne",
                "db.accounts.update(",
            ] {
                assert!(
                    !text.contains(write),
                    "{manifest} must not write any WebUI account ({write}); the first \
                     admin is an explicit provisioning step"
                );
            }
            assert!(
                text.contains("db.accounts.createIndex"),
                "{manifest} should still create the accounts uniqueness index"
            );
        }

        let server = read_code("webui/server/index.js");
        assert!(
            !server.contains("Account.register(newAccount"),
            "the dev-mode auto-registration of a default admin must stay removed"
        );
        assert!(
            !server.contains("'1423'"),
            "no hardcoded password may remain in the server entry point"
        );
    }

    /// The JWT signing/verification secret must have no default. With
    /// `|| 'change-me'` in place an attacker could sign
    /// `{user:{roles:['admin']}}` themselves and pass the `/api/db` gate without
    /// any account at all.
    #[test]
    fn the_jwt_secret_has_no_shipped_default() {
        for file in [
            "webui/server/routes/auth.js",
            "webui/server/routes/index.js",
        ] {
            let source = read_code(file);
            assert!(
                !source.contains("'change-me'"),
                "{file} must not fall back to a well-known signing secret"
            );
            assert!(
                !source.contains("JWT_SECRET_KEY ||"),
                "{file} must not default JWT_SECRET_KEY to anything"
            );
            assert!(
                source.contains("loadJwtSecret()"),
                "{file} must resolve the secret through the fail-fast loader"
            );
        }

        // The loader itself refuses the historical default and requires a real
        // length, and does so at require time so the server cannot start.
        let loader = read_code("webui/server/lib/jwt-secret.js");
        assert!(
            loader.contains("'change-me'"),
            "the loader must reject 'change-me' by name"
        );
        assert!(
            loader.contains("throw new Error"),
            "a bad secret must throw, not warn"
        );
        assert!(
            loader.contains("MIN_LENGTH"),
            "a length floor must be enforced"
        );
    }

    /// Every component must agree on the database name.
    ///
    /// The Node UI defaulted `DB_URI` to `open5gs` -- a leftover from the upstream
    /// project this was forked from -- while `mongo-init.js` seeds `nextgcore`. Not
    /// merely branding: the UI was reading a database nothing populates, so
    /// anything provisioned there was invisible to the UDR and anything seeded was
    /// invisible to the UI. The Rust side was corrected earlier for exactly this
    /// reason (see `NEXTGCORE_DEFAULT_DB_NAME`); the Node side was the last holdout.
    ///
    /// Guarded here because CI never runs Node, so nothing else would notice it
    /// drifting back.
    #[test]
    fn every_component_agrees_on_the_database_name() {
        assert_eq!(
            super::DEFAULT_DB_NAME,
            "nextgcore",
            "the shared default database name"
        );

        // The Mongo init script seeds it...
        let mongo_init = read_code("docs/assets/webui/mongo-init.js");
        assert!(
            mongo_init.contains("getSiblingDB('nextgcore')"),
            "mongo-init.js must seed the nextgcore database"
        );

        // ...and both Node entry points must read the same one.
        for file in ["webui/server/index.js", "webui/server/bin/create-admin.js"] {
            let source = read_code(file);
            assert!(
                !source.contains("open5gs"),
                "{file} must not reference the upstream open5gs database"
            );
            assert!(
                source.contains("mongodb://127.0.0.1/nextgcore"),
                "{file} must default DB_URI to the nextgcore database"
            );
        }
    }

    /// The session cookie must not travel in cleartext or be script-readable
    /// (TS 33.117 §4.2.5.1). `httpOnly` used to sit on the session options object
    /// rather than inside `cookie`, where express-session reads it, so it had no
    /// effect; `secure` was absent entirely.
    /// #1970: mongoose query logging writes subscriber documents (K, OPc) to the
    /// log. index.js must decide it through lib/mongoose-debug, which is off
    /// under the production SBI profile and redacts key fields (pinned by
    /// webui/server/lib/mongoose-debug.check.js, run in CI), never turn it on
    /// directly.
    ///
    /// REVERT-VERIFIED: with index.js back to `mongoose.set('debug', true)`,
    /// this fails. #2006: so does a `set('debug', true)` in a subdirectory of
    /// routes/, a `mongoose.set(D, true)`, and bin/create-admin.js without the
    /// DEBUG sanitiser.
    #[test]
    fn mongoose_debug_goes_through_the_redacting_helper_1970() {
        let server = read_code("webui/server/index.js");
        // #1983: any spelling of turning debug on, in any server file, must hand
        // mongoose the redacting logger and nothing else. #2006: in every
        // subdirectory too (node_modules aside).
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../webui/server");
        let mut files = Vec::new();
        let mut dirs = vec![root.clone()];
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(&dir).expect("webui/server").flatten() {
                let path = entry.path();
                if path.is_dir() {
                    if path.file_name().is_some_and(|n| n != "node_modules") {
                        dirs.push(path);
                    }
                } else if path.extension().is_some_and(|x| x == "js") {
                    files.push(path);
                }
            }
        }
        assert!(
            files.iter().any(|f| f.ends_with("bin/create-admin.js")),
            "the scan reaches the server's subdirectories"
        );
        let code = |file: &std::path::Path| -> String {
            // Comment lines may quote the old call (the helper's own doc does).
            std::fs::read_to_string(file)
                .unwrap_or_default()
                .lines()
                .filter(|l| {
                    let t = l.trim_start();
                    !(t.starts_with("//") || t.starts_with('*') || t.starts_with("/*"))
                })
                .collect::<Vec<_>>()
                .join("\n")
        };
        for file in &files {
            let text = code(file);
            for (at, _) in text.match_indices("set(") {
                let args: String = text[at + 4..]
                    .chars()
                    .take_while(|c| *c != ')')
                    .filter(|c| !c.is_whitespace())
                    .collect();
                let names_debug = ["'debug'", "\"debug\"", "`debug`"]
                    .iter()
                    .any(|q| args.starts_with(&format!("{q},")));
                assert!(
                    !names_debug || args.ends_with(",mongooseDebug"),
                    "{}: mongoose debug must be the redacting helper's value, got set({args})",
                    file.display()
                );
                // #2006: `mongoose.set(D, true)` with `const D = 'debug'` hides
                // the option's name: mongoose options are named literally.
                assert!(
                    !text[..at].ends_with("mongoose.") || args.starts_with(['\'', '"', '`']),
                    "{}: mongoose.set({args}) must name its option with a string literal",
                    file.display()
                );
            }
        }
        // And `DEBUG` (mquery's raw query log) is sanitised before mongoose
        // loads, in the server and (#2006) in every script under bin/ that
        // reaches mongoose, directly or through the models.
        for file in files.iter().filter(|f| {
            (f.ends_with("index.js") && f.parent() == Some(root.as_path()))
                || f.components().any(|c| c.as_os_str() == "bin")
        }) {
            let text = code(file);
            let Some(mongoose) = [
                "require('mongoose')",
                "require('../models",
                "require('./models",
            ]
            .iter()
            .filter_map(|r| text.find(r))
            .min() else {
                continue;
            };
            let sanitized = text.find("sanitizeDebugEnv(process.env)");
            assert!(
                sanitized.is_some_and(|s| s < mongoose),
                "{}: DEBUG must be sanitised before mongoose is required",
                file.display()
            );
        }
        assert!(
            server.contains("require('./lib/mongoose-debug').mongooseDebug(process.env)"),
            "index.js must decide mongoose debug through lib/mongoose-debug"
        );
    }

    #[test]
    fn the_session_cookie_is_hardened() {
        let server = read_code("webui/server/index.js");
        let cookie_block = server
            .split_once("cookie: {")
            .expect("a cookie configuration block")
            .1
            .split_once('}')
            .expect("a closed cookie block")
            .0;

        for attribute in ["httpOnly: true", "sameSite:", "secure:"] {
            assert!(
                cookie_block.contains(attribute),
                "the session cookie must set {attribute} -- block was: {cookie_block}"
            );
        }
        // Secure must be the default, with only an explicit opt-out, and (#1913)
        // the opt-out is decided by the profile-aware helper, which refuses it
        // under the production SBI profile. Its behaviour is pinned by
        // webui/server/lib/insecure-dev.check.js (run in CI).
        assert!(
            cookie_block.contains("secure: !insecureDev"),
            "`secure` must come from the profile-aware insecure-dev decision -- block was: \
             {cookie_block}"
        );
        assert!(
            server.contains("require('./lib/insecure-dev').insecureDev(process.env)"),
            "index.js must decide WEBUI_INSECURE_DEV through lib/insecure-dev (#1913)"
        );
        let helper = read_code("webui/server/lib/insecure-dev.js");
        assert!(
            helper.contains("sbiProfile(env) !== 'dev'") && helper.contains("throw new Error("),
            "the helper must refuse WEBUI_INSECURE_DEV outside the dev profile"
        );
    }
}
