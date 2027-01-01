//! Subscription Database Queries
//!
//! Provides functions for querying and updating subscriber data.
//! Ported from lib/dbi/subscription.c in the C implementation.

use mongodb::bson::{doc, Bson, Document};
use nextgcore_core::log_ue::log_ue;
use nextgcore_crypt::milenage::milenage_opc;
use serde::{Deserialize, Serialize};

use crate::mongoc::{get_subscriber_collection, DbiError, DbiResult};
use crate::store::run_blocking;
use crate::types::*;

/// Authentication information from database
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct NextgcoreDbiAuthInfo {
    pub k: [u8; NEXTGCORE_KEY_LEN],
    pub use_opc: bool,
    pub opc: [u8; NEXTGCORE_KEY_LEN],
    pub op: [u8; NEXTGCORE_KEY_LEN],
    pub amf: [u8; NEXTGCORE_AMF_LEN],
    pub rand: [u8; NEXTGCORE_RAND_LEN],
    pub sqn: u64,
    /// Provisioned authentication method (TS 29.505 AuthMethod), e.g. "5G_AKA"
    /// or "EAP_AKA_PRIME". Empty for subscriber docs provisioned before this
    /// field existed; the UDR GET builder then defaults to "5G_AKA".
    pub authentication_method: String,
    /// TS 29.505 `algorithmId` (#115): which f1-f5* parameter set generates this
    /// subscriber's authentication vectors. Empty when not provisioned, which the UDM
    /// treats as MILENAGE — the behaviour every existing subscriber already has.
    pub algorithm_id: String,
    /// TUAK TOPc (TS 35.231 §6.1), 256-bit. Populated iff `use_topc`.
    pub topc: [u8; 32],
    /// TUAK TOP, 256-bit, from which TOPc is derived when only TOP is provisioned.
    pub top: [u8; 32],
    /// Whether `topc` holds usable material.
    ///
    /// The same shape as `use_opc`, and for the same reason: a consumer must be able to
    /// tell "no TUAK operator field provisioned" from "an all-zero one", because the
    /// second would silently authenticate against the wrong key rather than failing.
    pub use_topc: bool,
    /// TS 29.505 `nswoAllowed` (#2657): whether the subscriber may use non-seamless WLAN
    /// offload.
    pub nswo_allowed: bool,
}

/// Manual `Debug` (no-auth-material-in-logs): the authentication material in
/// this type (k, opc, op, rand, sqn, topc, top) prints as `<redacted>`, so a future
/// `{:?}` in a log line cannot leak it.
impl std::fmt::Debug for NextgcoreDbiAuthInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut d = f.debug_struct("NextgcoreDbiAuthInfo");
        d.field("k", &"<redacted>");
        d.field("use_opc", &self.use_opc);
        d.field("opc", &"<redacted>");
        d.field("op", &"<redacted>");
        d.field("amf", &self.amf);
        d.field("rand", &"<redacted>");
        d.field("sqn", &"<redacted>");
        d.field("authentication_method", &self.authentication_method);
        d.field("algorithm_id", &self.algorithm_id);
        d.field("topc", &"<redacted>");
        d.field("top", &"<redacted>");
        d.field("use_topc", &self.use_topc);
        d.finish()
    }
}

/// Get authentication info for a subscriber
///
/// # Arguments
/// * `supi` - Subscriber Permanent Identifier (e.g., "imsi-123456789012345")
///
/// # Returns
/// * `Ok(NextgcoreDbiAuthInfo)` with authentication data
/// * `Err(DbiError)` on failure
pub fn nextgcore_dbi_auth_info(supi: &str) -> DbiResult<NextgcoreDbiAuthInfo> {
    let (supi_type, supi_id) = nextgcore_ue_id_key(supi)?;

    #[cfg(any(test, feature = "test-helpers"))]
    if crate::test_store::active() {
        return crate::test_store::auth_info(supi);
    }

    let collection = get_subscriber_collection()?;
    let query = doc! { supi_type: &supi_id };

    let document = collection
        .find_one(query, None)?
        .ok_or_else(|| DbiError::SubscriberNotFound(supi.to_string()))?;

    let security = document
        .get_document(NEXTGCORE_SECURITY_STRING)
        .map_err(|_| DbiError::FieldNotFound(NEXTGCORE_SECURITY_STRING.to_string()))?;

    Ok(parse_auth_info(security, supi))
}

/// Parses a subscriber's `security` sub-document into [`NextgcoreDbiAuthInfo`].
///
/// Split out of [`nextgcore_dbi_auth_info`] so the OPc-derivation invariant is
/// reachable in tests: that function reaches MongoDB, and its `test_store`
/// short-circuit returns a pre-built struct without ever running this parse.
pub(crate) fn parse_auth_info(security: &Document, supi: &str) -> NextgcoreDbiAuthInfo {
    let mut auth_info = NextgcoreDbiAuthInfo::default();
    let mut has_op = false;

    // Parse K
    if let Ok(k_str) = security.get_str(NEXTGCORE_K_STRING) {
        nextgcore_ascii_to_hex(k_str, &mut auth_info.k);
    }

    // Parse OPc
    if let Ok(opc_str) = security.get_str(NEXTGCORE_OPC_STRING) {
        auth_info.use_opc = true;
        nextgcore_ascii_to_hex(opc_str, &mut auth_info.opc);
    }

    // Parse OP
    if let Ok(op_str) = security.get_str(NEXTGCORE_OP_STRING) {
        nextgcore_ascii_to_hex(op_str, &mut auth_info.op);
        has_op = true;
    }

    // Derive OPc from (K, OP) when only OP was provisioned.
    //
    // OPc = OP XOR E_K(OP) (TS 33.102 Annex C.4). MILENAGE must be driven with
    // OPc, never with OP (TS 33.501 §6.1), and `encOpcKey` carries the OPc
    // (TS 29.505 §5.4.2.4).
    //
    // Deriving HERE rather than at each consumer makes `opc` an invariant of
    // this struct: whenever key material was provisioned at all, `opc` holds a
    // usable OPc and `use_opc` is true. That is what stops a consumer from
    // serving the raw OP by omitting a derivation step -- which is exactly the
    // bug this fixes: nextgcore-udrd emitted
    // `if use_opc { opc } else { op }` into encOpcKey, so an OP-only
    // subscriber authenticated with OP as its OPc and 5G-AKA failed.
    // nextgcore-hssd already derived correctly on all three Diameter paths
    // (swx_path.rs:259, cx_path.rs:173, s6a_path.rs:314); only the 5G path
    // skipped it. Those sites still work -- their `if use_opc` branch now
    // simply always takes the provisioned arm.
    //
    // An explicitly provisioned OPc is never overwritten: provisioning wins,
    // because deriving over operator-supplied material would silently discard
    // it. `op` stays populated for any other reader.
    if !auth_info.use_opc && has_op {
        match milenage_opc(&auth_info.k, &auth_info.op) {
            Ok(opc) => {
                auth_info.opc = opc;
                auth_info.use_opc = true;
            }
            Err(e) => {
                // Leave use_opc false rather than fall back to OP: a consumer
                // seeing no OPc fails authentication, which is the correct
                // outcome. Serving OP would authenticate against the wrong key.
                log::error!(
                    "OPc derivation from OP failed for {ue}: {e:?}. \
                     Authentication will fail for this subscriber -- \
                     provision opc directly, or fix the k/op values.",
                    ue = log_ue(supi)
                );
            }
        }
    }

    // Parse AMF
    if let Ok(amf_str) = security.get_str(NEXTGCORE_AMF_STRING) {
        nextgcore_ascii_to_hex(amf_str, &mut auth_info.amf);
    }

    // Parse RAND
    if let Ok(rand_str) = security.get_str(NEXTGCORE_RAND_STRING) {
        nextgcore_ascii_to_hex(rand_str, &mut auth_info.rand);
    }

    // Parse SQN
    if let Ok(sqn) = security.get_i64(NEXTGCORE_SQN_STRING) {
        auth_info.sqn = sqn as u64;
    }

    // Parse authenticationMethod (TS 29.505 AuthMethod). Absent in legacy
    // subscriber docs -> left empty and defaulted by the UDR GET builder.
    if let Ok(m) = security.get_str(NEXTGCORE_AUTH_METHOD_STRING) {
        auth_info.authentication_method = m.to_string();
    }

    auth_info.nswo_allowed = security
        .get_bool(NEXTGCORE_NSWO_ALLOWED_STRING)
        .unwrap_or(false);

    // #115: TS 29.505 algorithmId, opaque. Absent for every subscriber provisioned
    // before TUAK existed, which the UDM reads as MILENAGE.
    if let Ok(id) = security.get_str(NEXTGCORE_ALGORITHM_ID_STRING) {
        auth_info.algorithm_id = id.to_string();
    }

    // #115: the TUAK operator field. TOPc directly if provisioned, otherwise derived
    // from TOP and K — the same precedence as OPc/OP above, and for the same reason:
    // provisioning wins, because deriving over operator-supplied material would discard
    // it, and serving TOP where TOPc is wanted would authenticate against the wrong key.
    if let Ok(topc_str) = security.get_str(NEXTGCORE_TOPC_STRING) {
        nextgcore_ascii_to_hex(topc_str, &mut auth_info.topc);
        auth_info.use_topc = true;
    }
    if let Ok(top_str) = security.get_str(NEXTGCORE_TOP_STRING) {
        nextgcore_ascii_to_hex(top_str, &mut auth_info.top);
        if !auth_info.use_topc {
            match nextgcore_crypt::tuak::tuak_topc(&auth_info.top, &auth_info.k, 1) {
                Ok(topc) => {
                    auth_info.topc = topc;
                    auth_info.use_topc = true;
                }
                Err(e) => log::error!(
                    "TUAK TOPc derivation from TOP failed for {ue}: {e}. TUAK \
                     authentication will fail for this subscriber -- provision topc \
                     directly, or fix the k/top values.",
                    ue = log_ue(supi)
                ),
            }
        }
    }

    auth_info
}

/// Update SQN for a subscriber
///
/// # Arguments
/// * `supi` - Subscriber Permanent Identifier
/// * `sqn` - New sequence number
pub fn nextgcore_dbi_update_sqn(supi: &str, sqn: u64) -> DbiResult<()> {
    let (supi_type, supi_id) = nextgcore_ue_id_key(supi)?;

    #[cfg(any(test, feature = "test-helpers"))]
    if crate::test_store::active() {
        return crate::test_store::update_sqn(supi, sqn);
    }

    let collection = get_subscriber_collection()?;
    let query = doc! { supi_type: &supi_id };
    let update = doc! {
        "$set": {
            format!("{}.{}", NEXTGCORE_SECURITY_STRING, NEXTGCORE_SQN_STRING): sqn as i64
        }
    };

    collection.update_one(query, update, None)?;
    Ok(())
}

/// Store `sqn` for a subscriber if the stored SQN still has the SEQ of `read` (TS 33.102
/// Annex C.1.1.1: the bits above the 5 of IND). `Ok(false)` when it has another one: someone
/// else stored it since it was read (#2782).
pub fn nextgcore_dbi_update_sqn_since(supi: &str, read: u64, sqn: u64) -> DbiResult<bool> {
    let (supi_type, supi_id) = nextgcore_ue_id_key(supi)?;
    let first = read & NEXTGCORE_MAX_SQN & !0x1F;

    #[cfg(any(test, feature = "test-helpers"))]
    if crate::test_store::active() {
        return crate::test_store::update_sqn_since(supi, first, sqn);
    }

    let collection = get_subscriber_collection()?;
    let mut query = doc! { supi_type: &supi_id };
    query.extend(sqn_has_seq_of(first));
    let field = format!("{NEXTGCORE_SECURITY_STRING}.{NEXTGCORE_SQN_STRING}");
    let update = doc! { "$set": { field: sqn as i64 } };
    Ok(collection.update_one(query, update, None)?.matched_count > 0)
}

/// The condition that [`nextgcore_dbi_auth_info`] reads an SQN from `first` to `first` + 31.
/// It reads 0 when there is none, or one that is not a 64-bit integer.
fn sqn_has_seq_of(first: u64) -> Document {
    let field = format!("{NEXTGCORE_SECURITY_STRING}.{NEXTGCORE_SQN_STRING}");
    let same_seq =
        doc! { &field: { "$type": "long", "$gte": first as i64, "$lt": (first + 0x20) as i64 } };
    if first != 0 {
        return same_seq;
    }
    doc! { "$or": [same_seq, { field: { "$not": { "$type": "long" } } }] }
}

/// Increment SQN for a subscriber (by 32, with 48-bit wrap)
///
/// # Arguments
/// * `supi` - Subscriber Permanent Identifier
pub fn nextgcore_dbi_increment_sqn(supi: &str) -> DbiResult<()> {
    let (supi_type, supi_id) = nextgcore_ue_id_key(supi)?;

    #[cfg(any(test, feature = "test-helpers"))]
    if crate::test_store::active() {
        return crate::test_store::inc_sqn(supi);
    }

    let collection = get_subscriber_collection()?;
    let query = doc! { supi_type: &supi_id };

    // Increment by 32
    let update_inc = doc! {
        "$inc": {
            format!("{}.{}", NEXTGCORE_SECURITY_STRING, NEXTGCORE_SQN_STRING): 32_i64
        }
    };
    collection.update_one(query.clone(), update_inc, None)?;

    // Apply 48-bit mask using bitwise AND
    let update_bit = doc! {
        "$bit": {
            format!("{}.{}", NEXTGCORE_SECURITY_STRING, NEXTGCORE_SQN_STRING): {
                "and": NEXTGCORE_MAX_SQN as i64
            }
        }
    };
    collection.update_one(query, update_bit, None)?;

    Ok(())
}

/// Update IMEISV for a subscriber
///
/// # Arguments
/// * `supi` - Subscriber Permanent Identifier
/// * `imeisv` - IMEISV string
pub fn nextgcore_dbi_update_imeisv(supi: &str, imeisv: &str) -> DbiResult<()> {
    let (supi_type, supi_id) = nextgcore_ue_id_key(supi)?;

    log::debug!("SUPI type: {supi_type}, SUPI id: {supi_id}, imeisv: {imeisv}");

    let collection = get_subscriber_collection()?;
    let query = doc! { supi_type: &supi_id };
    let update = doc! {
        "$set": {
            NEXTGCORE_IMEISV_STRING: imeisv
        }
    };

    collection.update_one(query, update, None)?;
    Ok(())
}

/// Authentication credentials for provisioning a subscriber.
///
/// Used by the UDR `PUT
/// /subscription-data/{ueId}/authentication-data/authentication-subscription`
/// provisioning path (TS 29.505) to create or replace the stored
/// AuthenticationSubscription credentials.
#[derive(Clone, Default)]
pub struct NextgcoreDbiAuthProvision {
    /// Permanent key K as a hex string (32 hex chars)
    pub k_hex: String,
    /// OPc as a hex string, if provisioned
    pub opc_hex: Option<String>,
    /// OP as a hex string, if provisioned
    pub op_hex: Option<String>,
    /// Authentication Management Field as a hex string (4 hex chars)
    pub amf_hex: String,
    /// Initial sequence number
    pub sqn: u64,
    /// Authentication method (TS 29.505 AuthMethod), e.g. "5G_AKA" / "EAP_AKA_PRIME".
    pub auth_method: String,
    /// TS 29.505 `algorithmId` (#115), opaque and operator-specific.
    pub algorithm_id: Option<String>,
    /// TS 29.505 `encTopcKey`: TUAK TOPc as 64 hex characters.
    pub topc_hex: Option<String>,
    /// TUAK TOP as 64 hex characters, when TOPc is not provisioned directly.
    pub top_hex: Option<String>,
    /// TS 29.505 `nswoAllowed` (#2657). Always written: a permission that is no longer in the
    /// subscription ends.
    pub nswo_allowed: bool,
}

/// Manual `Debug` (no-auth-material-in-logs): the authentication material in
/// this type (k_hex, opc_hex, op_hex, sqn, topc_hex, top_hex) prints as `<redacted>`, so a future
/// `{:?}` in a log line cannot leak it.
impl std::fmt::Debug for NextgcoreDbiAuthProvision {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut d = f.debug_struct("NextgcoreDbiAuthProvision");
        d.field("k_hex", &"<redacted>");
        d.field("opc_hex", &"<redacted>");
        d.field("op_hex", &"<redacted>");
        d.field("amf_hex", &self.amf_hex);
        d.field("sqn", &"<redacted>");
        d.field("auth_method", &self.auth_method);
        d.field("algorithm_id", &self.algorithm_id);
        d.field("topc_hex", &"<redacted>");
        d.field("top_hex", &"<redacted>");
        d.field("nswo_allowed", &self.nswo_allowed);
        d.finish()
    }
}

/// Create or replace the authentication subscription for a subscriber.
///
/// Upserts the `security` sub-document of the subscriber document. Returns
/// `Ok(true)` when a new subscriber document was created (HTTP 201 path) and
/// `Ok(false)` when an existing document was updated (HTTP 204 path).
pub fn nextgcore_dbi_provision_auth_info(
    supi: &str,
    p: &NextgcoreDbiAuthProvision,
) -> DbiResult<bool> {
    let (supi_type, supi_id) = nextgcore_ue_id_key(supi)?;

    #[cfg(any(test, feature = "test-helpers"))]
    if crate::test_store::active() {
        return crate::test_store::provision_auth_info(supi, p);
    }

    let collection = get_subscriber_collection()?;
    let query = doc! { supi_type: &supi_id };

    let mut set = doc! {
        format!("{}.{}", NEXTGCORE_SECURITY_STRING, NEXTGCORE_K_STRING): &p.k_hex,
        format!("{}.{}", NEXTGCORE_SECURITY_STRING, NEXTGCORE_AMF_STRING): &p.amf_hex,
        format!("{}.{}", NEXTGCORE_SECURITY_STRING, NEXTGCORE_SQN_STRING): p.sqn as i64,
        format!("{}.{}", NEXTGCORE_SECURITY_STRING, NEXTGCORE_AUTH_METHOD_STRING): &p.auth_method,
        format!("{}.{}", NEXTGCORE_SECURITY_STRING, NEXTGCORE_NSWO_ALLOWED_STRING): p.nswo_allowed,
    };
    if let Some(opc) = &p.opc_hex {
        set.insert(
            format!("{}.{}", NEXTGCORE_SECURITY_STRING, NEXTGCORE_OPC_STRING),
            opc.as_str(),
        );
    }
    if let Some(op) = &p.op_hex {
        set.insert(
            format!("{}.{}", NEXTGCORE_SECURITY_STRING, NEXTGCORE_OP_STRING),
            op.as_str(),
        );
    }
    // #115
    if let Some(id) = &p.algorithm_id {
        set.insert(
            format!(
                "{}.{}",
                NEXTGCORE_SECURITY_STRING, NEXTGCORE_ALGORITHM_ID_STRING
            ),
            id.as_str(),
        );
    }
    if let Some(topc) = &p.topc_hex {
        set.insert(
            format!("{}.{}", NEXTGCORE_SECURITY_STRING, NEXTGCORE_TOPC_STRING),
            topc.as_str(),
        );
    }
    if let Some(top) = &p.top_hex {
        set.insert(
            format!("{}.{}", NEXTGCORE_SECURITY_STRING, NEXTGCORE_TOP_STRING),
            top.as_str(),
        );
    }

    let opts = mongodb::options::UpdateOptions::builder()
        .upsert(true)
        .build();
    let result = collection.update_one(query, doc! { "$set": set }, opts)?;
    Ok(result.upserted_id.is_some())
}

/// Async, non-blocking wrapper for [`nextgcore_dbi_provision_auth_info`].
pub async fn nextgcore_dbi_provision_auth_info_async(
    supi: String,
    p: NextgcoreDbiAuthProvision,
) -> DbiResult<bool> {
    run_blocking(move || nextgcore_dbi_provision_auth_info(&supi, &p)).await
}

/// Update MME information for a subscriber
///
/// # Arguments
/// * `supi` - Subscriber Permanent Identifier
/// * `mme_host` - MME host name
/// * `mme_realm` - MME realm
/// * `purge_flag` - Purge flag
pub fn nextgcore_dbi_update_mme(
    supi: &str,
    mme_host: &str,
    mme_realm: &str,
    purge_flag: bool,
) -> DbiResult<()> {
    let (supi_type, supi_id) = nextgcore_ue_id_key(supi)?;

    log::debug!(
        "SUPI type: {supi_type}, SUPI id: {supi_id}, mme_host: {mme_host}, mme_realm: {mme_realm}"
    );

    let collection = get_subscriber_collection()?;
    let query = doc! { supi_type: &supi_id };

    // Get current timestamp
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_micros() as i64)
        .unwrap_or(0);

    let update = doc! {
        "$set": {
            NEXTGCORE_MME_HOST_STRING: mme_host,
            NEXTGCORE_MME_REALM_STRING: mme_realm,
            NEXTGCORE_MME_TIMESTAMP_STRING: timestamp,
            NEXTGCORE_PURGE_FLAG_STRING: purge_flag
        }
    };

    collection.update_one(query, update, None)?;
    Ok(())
}

/// Get full subscription data for a subscriber
///
/// # Arguments
/// * `supi` - Subscriber Permanent Identifier
pub fn nextgcore_dbi_subscription_data(supi: &str) -> DbiResult<NextgcoreSubscriptionData> {
    let (supi_type, supi_id) = nextgcore_ue_id_key(supi)?;

    // #87: the mirror answers only when a test has provisioned identities or
    // subscriber documents, so enabling the store for the authentication tests
    // leaves every other handler's view of the subscriber DB unchanged. #1526: the
    // identity and the document are one subscriber, merged as Mongo's single
    // document would be (`test_store::subscription_data`).
    #[cfg(any(test, feature = "test-helpers"))]
    if crate::test_store::identities_active() || crate::test_store::documents_active() {
        return crate::test_store::subscription_data(supi);
    }

    let collection = get_subscriber_collection()?;
    let query = doc! { supi_type: &supi_id };

    let document = collection
        .find_one(query, None)?
        .ok_or_else(|| DbiError::SubscriberNotFound(supi.to_string()))?;

    Ok(parse_subscription_document(&document))
}

/// The member `name` of a record as JSON text: a sub-document, or its JSON text.
pub(crate) fn json_text(document: &Document, name: &str) -> Option<String> {
    use mongodb::bson::Bson;
    match document.get(name)? {
        Bson::Document(d) => Some(Bson::Document(d.clone()).into_relaxed_extjson().to_string()),
        Bson::String(text) if !text.trim().is_empty() => Some(text.clone()),
        _ => None,
    }
}

/// The Closed Access Groups of a record (#3202). What is not a PLMN or a CAG ID (TS 29.571
/// §5.4.4.3, Table 5.4.2-1) is left out, so it allows nothing.
fn parse_cag_infos(
    document: &Document,
) -> std::collections::BTreeMap<String, crate::types::NextgcoreCagInfo> {
    let is_plmn = |plmn: &str| {
        plmn.split_once('-').is_some_and(|(mcc, mnc)| {
            mcc.len() == 3
                && matches!(mnc.len(), 2 | 3)
                && (mcc.bytes().chain(mnc.bytes())).all(|b| b.is_ascii_digit())
        })
    };
    let is_cag = |id: &&str| id.len() == 8 && id.bytes().all(|b| b.is_ascii_hexdigit());
    let Ok(infos) = document.get_document(NEXTGCORE_CAG_INFOS_STRING) else {
        return Default::default();
    };
    infos
        .iter()
        .filter(|(plmn, _)| is_plmn(plmn))
        .filter_map(|(plmn, info)| {
            let info = info.as_document()?;
            let ids = info.get_array("allowedCagList").ok()?.iter();
            let info = crate::types::NextgcoreCagInfo {
                allowed: ids
                    .filter_map(|id| id.as_str().filter(is_cag).map(String::from))
                    .collect(),
                only: info.get_bool("cagOnlyIndicator").ok(),
            };
            Some((plmn.clone(), info))
        })
        .collect()
}

/// The short message service of a record (#3865). What is not clearly a service is none, and
/// what is not clearly free is barred.
fn parse_sms(document: &Document) -> crate::types::NextgcoreSms {
    let Ok(sms) = document.get_document(NEXTGCORE_SMS_STRING) else {
        return Default::default();
    };
    let given = |name| sms.get_bool(name) == Ok(true);
    let barred = |name| {
        !matches!(
            sms.get(name),
            None | Some(Bson::Null | Bson::Boolean(false))
        )
    };
    crate::types::NextgcoreSms {
        mo: given("mo"),
        mt: given("mt"),
        mo_barred: barred("mo_barred"),
        mt_barred: barred("mt_barred"),
    }
}

/// The groups of a record (#2833). What is not a `GroupId` (TS 29.571 Table 5.3.2-1) is left
/// out.
fn parse_internal_group_ids(document: &Document) -> Vec<String> {
    let is_group = |id: &&str| {
        let parts: Vec<&str> = id.split('-').collect();
        let [service, mcc, mnc, local] = parts[..] else {
            return false;
        };
        let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
        let hex = |s: &str| s.bytes().all(|b| b.is_ascii_hexdigit());
        service.len() == 8
            && hex(service)
            && mcc.len() == 3
            && digits(mcc)
            && matches!(mnc.len(), 2 | 3)
            && digits(mnc)
            && (2..=20).contains(&local.len())
            && local.len() % 2 == 0
            && hex(local)
    };
    let ids = document.get_array(NEXTGCORE_INTERNAL_GROUP_IDS_STRING);
    let ids = ids.into_iter().flatten();
    ids.filter_map(|id| id.as_str().filter(is_group).map(String::from))
        .collect()
}

/// The [`NextgcoreSubscriptionData`] of one `subscribers` document, shared by the
/// Mongo read and the test mirror's document store.
pub(crate) fn parse_subscription_document(document: &Document) -> NextgcoreSubscriptionData {
    let mut subscription_data = NextgcoreSubscriptionData::new();

    // Parse IMSI
    if let Ok(imsi) = document.get_str(NEXTGCORE_IMSI_STRING) {
        subscription_data.imsi = Some(imsi.to_string());
    }

    // Parse MSISDN array
    if let Ok(msisdn_array) = document.get_array(NEXTGCORE_MSISDN_STRING) {
        for msisdn_val in msisdn_array {
            if subscription_data.num_of_msisdn >= NEXTGCORE_MAX_NUM_OF_MSISDN {
                break;
            }
            if let Bson::String(bcd) = msisdn_val {
                let mut msisdn = NextgcoreMsisdn::default();
                msisdn.bcd = bcd.clone();
                nextgcore_bcd_to_buffer(bcd, &mut msisdn.buf);
                msisdn.len = msisdn.buf.len();
                subscription_data.msisdn.push(msisdn);
                subscription_data.num_of_msisdn += 1;
            }
        }
    }

    // Parse the External Identifier(s) (nextgsim#480): a string or an array.
    subscription_data.external_ids = parse_external_ids(document);

    // Parse access restriction data
    if let Ok(ard) = document.get_i32(NEXTGCORE_ACCESS_RESTRICTION_DATA_STRING) {
        subscription_data.access_restriction_data = ard;
    }

    // Parse subscriber status
    if let Ok(ss) = document.get_i32(NEXTGCORE_SUBSCRIBER_STATUS_STRING) {
        subscription_data.subscriber_status = ss;
    }

    // Parse operator determined barring
    if let Ok(odb) = document.get_i32(NEXTGCORE_OPERATOR_DETERMINED_BARRING_STRING) {
        subscription_data.operator_determined_barring = odb;
    }

    // Parse network access mode
    if let Ok(nam) = document.get_i32(NEXTGCORE_NETWORK_ACCESS_MODE_STRING) {
        subscription_data.network_access_mode = nam;
    }

    // Parse subscribed RAU/TAU timer
    if let Ok(timer) = document.get_i32(NEXTGCORE_SUBSCRIBED_RAU_TAU_TIMER_STRING) {
        subscription_data.subscribed_rau_tau_timer = timer;
    }

    // Parse AMBR
    if let Ok(ambr_doc) = document.get_document(NEXTGCORE_AMBR_STRING) {
        subscription_data.ambr = parse_ambr(ambr_doc);
    }

    // Parse subscribed 3GPP-Charging-Characteristics (#56). Read verbatim: this
    // layer does not know the S6a wire format, and validating here would reject a
    // value the S6a layer might still be able to use.
    if let Ok(cc) = document.get_str(NEXTGCORE_CHARGING_CHARACTERISTICS_STRING) {
        if !cc.trim().is_empty() {
            subscription_data.charging_characteristics = Some(cc.to_string());
        }
    }

    // #2260: the Ranging/SL privacy profile, a sub-document or its JSON text.
    subscription_data.ranging_sl_privacy = json_text(document, NEXTGCORE_RANGING_SL_PRIVACY_STRING);
    subscription_data.sor_info = json_text(document, NEXTGCORE_SOR_INFO_STRING);
    subscription_data.upu_info = json_text(document, NEXTGCORE_UPU_INFO_STRING);
    subscription_data.am_data = json_text(document, NEXTGCORE_AM_DATA_STRING);

    // #3355: what is not clearly a consent is none.
    if let Ok(consent) = document.get_document(NEXTGCORE_USER_CONSENT_STRING) {
        let of_purpose = |(purpose, given): (&String, &mongodb::bson::Bson)| {
            let given = if given.as_str() == Some("CONSENT_GIVEN") {
                "CONSENT_GIVEN"
            } else {
                "CONSENT_NOT_GIVEN"
            };
            (purpose.clone(), given.to_string())
        };
        subscription_data.user_consent = consent.iter().map(of_purpose).collect();
    }

    subscription_data.cag_infos = parse_cag_infos(document);
    subscription_data.sms = parse_sms(document);
    subscription_data.internal_group_ids = parse_internal_group_ids(document);
    subscription_data.suppress_nssrg = document.get_bool(NEXTGCORE_SUPPRESS_NSSRG_STRING).ok();

    // Parse slice array
    parse_subscribed_slices(document, &mut subscription_data);

    // Parse MME host
    if let Ok(mme_host) = document.get_str(NEXTGCORE_MME_HOST_STRING) {
        subscription_data.mme_host = Some(mme_host.to_string());
    }

    // Parse MME realm
    if let Ok(mme_realm) = document.get_str(NEXTGCORE_MME_REALM_STRING) {
        subscription_data.mme_realm = Some(mme_realm.to_string());
    }

    // Parse purge flag
    if let Ok(purge_flag) = document.get_bool(NEXTGCORE_PURGE_FLAG_STRING) {
        subscription_data.purge_flag = purge_flag;
    }

    subscription_data
}

// ============================================================================
// Async (non-blocking) wrappers
// ============================================================================
//
// The functions above call the *synchronous* MongoDB driver (`find_one`,
// `update_one`), which blocks the calling thread on network I/O. When invoked
// from an `async fn` running on a tokio worker thread (e.g. UDR/NSSF SBI
// handlers during the 5G-AKA auth flow), that blocks the whole runtime and
// stalls every other task on the thread (DANGER-ZONES B1: `nextgcore_mongoc()`
// reaches 18 modules).
//
// These wrappers offload the blocking call with `run_blocking`,
// mirroring `nextgcore_dbi_init_async` in mongoc.rs. They take owned `String` args so
// the closure is `'static`. Async call sites should prefer these; the sync
// versions remain for non-async contexts (FSM handlers, tests, EPC paths).

/// Async, non-blocking wrapper for [`nextgcore_dbi_auth_info`].
pub async fn nextgcore_dbi_auth_info_async(supi: String) -> DbiResult<NextgcoreDbiAuthInfo> {
    run_blocking(move || nextgcore_dbi_auth_info(&supi)).await
}

/// Async, non-blocking wrapper for [`nextgcore_dbi_update_sqn`].
pub async fn nextgcore_dbi_update_sqn_async(supi: String, sqn: u64) -> DbiResult<()> {
    run_blocking(move || nextgcore_dbi_update_sqn(&supi, sqn)).await
}

/// Async, non-blocking wrapper for [`nextgcore_dbi_update_sqn_since`].
pub async fn nextgcore_dbi_update_sqn_since_async(
    supi: String,
    read: u64,
    sqn: u64,
) -> DbiResult<bool> {
    run_blocking(move || nextgcore_dbi_update_sqn_since(&supi, read, sqn)).await
}

/// Async, non-blocking wrapper for [`nextgcore_dbi_increment_sqn`].
pub async fn nextgcore_dbi_increment_sqn_async(supi: String) -> DbiResult<()> {
    run_blocking(move || nextgcore_dbi_increment_sqn(&supi)).await
}

/// Async, non-blocking wrapper for [`nextgcore_dbi_update_imeisv`].
pub async fn nextgcore_dbi_update_imeisv_async(supi: String, imeisv: String) -> DbiResult<()> {
    run_blocking(move || nextgcore_dbi_update_imeisv(&supi, &imeisv)).await
}

/// Async, non-blocking wrapper for [`nextgcore_dbi_subscription_data`].
pub async fn nextgcore_dbi_subscription_data_async(
    supi: String,
) -> DbiResult<NextgcoreSubscriptionData> {
    run_blocking(move || nextgcore_dbi_subscription_data(&supi)).await
}

/// Async, non-blocking wrapper for [`nextgcore_dbi_subscription_data_5g`].
pub async fn nextgcore_dbi_subscription_data_5g_async(
    supi: String,
) -> DbiResult<NextgcoreSubscriptionData> {
    run_blocking(move || nextgcore_dbi_subscription_data_5g(&supi)).await
}

/// Async, non-blocking wrapper for [`nextgcore_dbi_policy_subscription`].
pub async fn nextgcore_dbi_policy_subscription_async(
    supi: String,
) -> DbiResult<NextgcoreSubscriptionData> {
    run_blocking(move || nextgcore_dbi_policy_subscription(&supi)).await
}

/// The subscriber document's External Identifiers (nextgsim#480).
///
/// `extid` may be one string or an array of strings: the identity lookup
/// `{extid: <value>}` matches either shape, so both are accepted here too.
/// Empty and non-string entries are skipped, and at most
/// [`NEXTGCORE_MAX_NUM_OF_EXTID`] are kept.
pub(crate) fn parse_external_ids(document: &Document) -> Vec<String> {
    let values: Vec<&Bson> = match document.get(NEXTGCORE_EXTID_STRING) {
        Some(Bson::Array(a)) => a.iter().collect(),
        Some(v @ Bson::String(_)) => vec![v],
        _ => Vec::new(),
    };
    values
        .into_iter()
        .filter_map(|v| match v {
            Bson::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
            _ => None,
        })
        .take(NEXTGCORE_MAX_NUM_OF_EXTID)
        .collect()
}

/// Read the bit rates of an AMBR, MBR or GBR, in bit/s.
pub(crate) fn parse_ambr(doc: &Document) -> NextgcoreAmbr {
    // The numbers can be 64-bit integers (#3930), or doubles, as the mongo shell writes them.
    let number = |value: &Bson| match value {
        Bson::Int32(n) => u64::try_from(*n).ok(),
        Bson::Int64(n) => u64::try_from(*n).ok(),
        Bson::Double(n) if n.fract() == 0.0 && *n >= 0.0 => Some(*n as u64),
        _ => None,
    };
    let rate = |direction| {
        let rate = doc.get_document(direction).ok()?;
        let value = rate.get(NEXTGCORE_VALUE_STRING).and_then(number)?;
        let unit = rate.get(NEXTGCORE_UNIT_STRING).and_then(number);
        let factor = 1000u64.saturating_pow(unit.unwrap_or(0).min(7) as u32);
        Some(value.saturating_mul(factor))
    };
    NextgcoreAmbr {
        downlink: rate(NEXTGCORE_DOWNLINK_STRING).unwrap_or(0),
        uplink: rate(NEXTGCORE_UPLINK_STRING).unwrap_or(0),
    }
}

/// Parse QoS from BSON document
fn parse_qos(doc: &Document) -> NextgcoreQos {
    let mut qos = NextgcoreQos::default();

    if let Ok(index) = doc.get_i32(NEXTGCORE_INDEX_STRING) {
        qos.index = index as u8;
    }

    if let Ok(arp_doc) = doc.get_document(NEXTGCORE_ARP_STRING) {
        if let Ok(pl) = arp_doc.get_i32(NEXTGCORE_PRIORITY_LEVEL_STRING) {
            qos.arp.priority_level = pl as u8;
        }
        if let Ok(pec) = arp_doc.get_i32(NEXTGCORE_PRE_EMPTION_CAPABILITY_STRING) {
            qos.arp.pre_emption_capability = pec as u8;
        }
        if let Ok(pev) = arp_doc.get_i32(NEXTGCORE_PRE_EMPTION_VULNERABILITY_STRING) {
            qos.arp.pre_emption_vulnerability = pev as u8;
        }
    }

    qos
}

/// Parse a subscriber document's `slice` array into `data` (at most
/// `NEXTGCORE_MAX_NUM_OF_SLICE`). Shared by the MongoDB reads and the test store's mirror, so
/// both parse one shape.
pub(crate) fn parse_subscribed_slices(document: &Document, data: &mut NextgcoreSubscriptionData) {
    let slices = match document.get(NEXTGCORE_SLICE_STRING) {
        None | Some(Bson::Null) => return,
        Some(Bson::Array(slices)) => slices,
        Some(_) => {
            data.slice_remarks
                .push("they are not a list; none is served".to_string());
            return;
        }
    };
    for slice in slices {
        if data.all_slices().count() >= NEXTGCORE_MAX_NUM_OF_SLICE {
            break;
        }
        let Some(slice_doc) = slice.as_document() else {
            data.slice_remarks
                .push("a slice that is not a document is not served".to_string());
            continue;
        };
        let Some(sst) = parse_slice_sst(slice_doc) else {
            data.slice_remarks
                .push("a slice without an sst from 0 to 255 is not served".to_string());
            continue;
        };
        let (sd, remark) = parse_slice_sd(slice_doc);
        if let Some(remark) = remark {
            data.slice_remarks
                .push(format!("slice with sst {sst}: {remark}"));
        }
        match sd {
            Some(sd) => {
                let s_nssai = NextgcoreSNssai { sst, sd };
                data.slice.push(parse_slice_data(slice_doc, s_nssai));
                data.num_of_slice += 1;
            }
            None => {
                let s_nssai = NextgcoreSNssai::new(sst, None);
                data.slices_with_wrong_sd
                    .push(parse_slice_data(slice_doc, s_nssai));
            }
        }
    }
}

/// The SST of a subscriber `slice` document. `None`: it has none.
pub(crate) fn parse_slice_sst(slice_doc: &Document) -> Option<u8> {
    u8::try_from(whole_number(slice_doc.get(NEXTGCORE_SST_STRING)?)?).ok()
}

/// The SD of a subscriber `slice` document (#1514, #3974), and what is wrong with it.
///
/// An `sd` that is absent, null or empty means no SD, which this crate carries as the reserved
/// value FFFFFF (TS 23.003 clause 28.4.2, `NEXTGCORE_S_NSSAI_NO_SD_VALUE`). TS 29.571 Table
/// 5.4.4.2-1 has six hex digits for one. Fewer digits are read with leading zeros, as release
/// 0.1.0 did, since they can mean nothing else. Any other value is no SD that can be read,
/// `None`: the slice is then not served, because without its SD it would be another slice.
///
/// The subscription read and the session-data read both go through here, so they agree on the
/// same stored slice.
pub(crate) fn parse_slice_sd(slice_doc: &Document) -> (Option<NextgcoreUint24>, Option<String>) {
    let text = match slice_doc.get(NEXTGCORE_SD_STRING) {
        None | Some(Bson::Null) => "",
        Some(Bson::String(sd)) => sd.as_str(),
        Some(other) => {
            let kind = other.element_type();
            let remark = format!("its sd is a {kind:?} and not a text; the slice is not served");
            return (None, Some(remark));
        }
    };
    if text.is_empty() {
        let no_sd = NextgcoreUint24::new(NEXTGCORE_S_NSSAI_NO_SD_VALUE);
        return (Some(no_sd), None);
    }
    if let Some(sd) = NextgcoreUint24::from_hex_string(text) {
        return (Some(sd), None);
    }
    match NextgcoreUint24::from_hex_string(&format!("{text:0>6}")) {
        Some(sd) => {
            let remark = format!(
                "its sd {text:?} has not six hex digits; read as {:06x}",
                sd.v
            );
            (Some(sd), Some(remark))
        }
        None => {
            let start: String = text.chars().take(16).collect();
            let remark = format!("its sd {start:?} is not six hex digits; the slice is not served");
            (None, Some(remark))
        }
    }
}

/// Parse the slice data of a BSON document whose S-NSSAI is `s_nssai`.
fn parse_slice_data(doc: &Document, s_nssai: NextgcoreSNssai) -> NextgcoreSliceData {
    let mut slice_data = NextgcoreSliceData {
        s_nssai,
        ..Default::default()
    };

    // Default indicator
    if let Ok(di) = doc.get_bool(NEXTGCORE_DEFAULT_INDICATOR_STRING) {
        slice_data.default_indicator = di;
    }

    // #3909
    let groups = doc.get_array(NEXTGCORE_NSSRG_STRING).into_iter().flatten();
    for group in groups.filter_map(|g| g.as_str().filter(|g| !g.is_empty())) {
        if !slice_data.nssrg.iter().any(|g| g == group) {
            slice_data.nssrg.push(group.to_string());
        }
    }

    // Parse sessions
    if let Ok(session_array) = doc.get_array(NEXTGCORE_SESSION_STRING) {
        for session_val in session_array {
            if slice_data.num_of_session >= NEXTGCORE_MAX_NUM_OF_SESS {
                break;
            }
            if let Bson::Document(session_doc) = session_val {
                let session = parse_session(session_doc);
                slice_data.session.push(session);
                slice_data.num_of_session += 1;
            }
        }
    }

    slice_data
}

fn whole_number(value: &Bson) -> Option<i32> {
    match value {
        Bson::Int32(n) => Some(*n),
        Bson::Int64(n) => i32::try_from(*n).ok(),
        // The mongo shell writes every number as a double.
        Bson::Double(n) if n.fract() == 0.0 && n.abs() < f64::from(i32::MAX) => Some(*n as i32),
        _ => None,
    }
}

/// Read the type of a session, the limits of an Ethernet session (#3910), and whether it needs a
/// secondary authentication (#3947).
pub(crate) fn parse_session_type(doc: &Document, session: &mut NextgcoreSession) {
    use crate::types::session_type::{ABSENT, UNREADABLE};
    let member = |name: &str| doc.get(name).filter(|v| **v != Bson::Null);
    session.session_type = member(NEXTGCORE_TYPE_STRING).map_or(ABSENT, |value| {
        whole_number(value)
            .filter(|n| *n != ABSENT)
            .unwrap_or(UNREADABLE)
    });
    let json = |name| member(name).map(|v| v.clone().into_relaxed_extjson().to_string());
    session.allowed_mac_addresses = json(NEXTGCORE_ALLOWED_MAC_ADDRESSES_STRING);
    session.allowed_vlan_tags = json(NEXTGCORE_ALLOWED_VLAN_TAGS_STRING);
    session.secondary_auth = match member(NEXTGCORE_SECONDARY_AUTH_STRING) {
        None | Some(Bson::Boolean(false)) => NextgcoreSecondaryAuth::NotNeeded,
        Some(Bson::Boolean(true)) => NextgcoreSecondaryAuth::Needed,
        Some(_) => NextgcoreSecondaryAuth::Unreadable,
    };
}

/// Parse session from BSON document
fn parse_session(doc: &Document) -> NextgcoreSession {
    let mut session = NextgcoreSession::default();

    if let Ok(name) = doc.get_str(NEXTGCORE_NAME_STRING) {
        session.name = Some(name.to_string());
    }

    parse_session_type(doc, &mut session);

    if let Ok(lbo) = doc.get_bool(NEXTGCORE_LBO_ROAMING_ALLOWED_STRING) {
        session.lbo_roaming_allowed = lbo;
    }

    // #264. Absent leaves it `false` from `Default`, which is the additive migration:
    // every existing subscriber document lacks the key and keeps behaving as it did.
    if let Ok(default_dnn) = doc.get_bool(NEXTGCORE_DEFAULT_DNN_INDICATOR_STRING) {
        session.default_dnn_indicator = default_dnn;
    }

    if let Ok(qos_doc) = doc.get_document(NEXTGCORE_QOS_STRING) {
        session.qos = parse_qos(qos_doc);
    }

    if let Ok(ambr_doc) = doc.get_document(NEXTGCORE_AMBR_STRING) {
        session.ambr = parse_ambr(ambr_doc);
    }

    // Parse SMF IP
    if let Ok(smf_doc) = doc.get_document(NEXTGCORE_SMF_STRING) {
        if let Ok(ipv4_str) = smf_doc.get_str(NEXTGCORE_IPV4_STRING) {
            if let Ok(addr) = ipv4_str.parse::<std::net::Ipv4Addr>() {
                session.smf_ip.ipv4 = true;
                session.smf_ip.addr = u32::from(addr);
            }
        }
        if let Ok(ipv6_str) = smf_doc.get_str(NEXTGCORE_IPV6_STRING) {
            if let Ok(addr) = ipv6_str.parse::<std::net::Ipv6Addr>() {
                session.smf_ip.ipv6 = true;
                session.smf_ip.addr6 = addr.octets();
            }
        }
    }

    // Parse UE IP
    if let Ok(ue_doc) = doc.get_document(NEXTGCORE_UE_STRING) {
        if let Ok(ipv4_str) = ue_doc.get_str(NEXTGCORE_IPV4_STRING) {
            if let Ok(addr) = ipv4_str.parse::<std::net::Ipv4Addr>() {
                session.ue_ip.ipv4 = true;
                session.ue_ip.addr = u32::from(addr);
            }
        }
        if let Ok(ipv6_str) = ue_doc.get_str(NEXTGCORE_IPV6_STRING) {
            if let Ok(addr) = ipv6_str.parse::<std::net::Ipv6Addr>() {
                session.ue_ip.ipv6 = true;
                session.ue_ip.addr6 = addr.octets();
            }
        }
    }

    // Parse IPv4 framed routes
    if let Ok(routes_array) = doc.get_array(NEXTGCORE_IPV4_FRAMED_ROUTES_STRING) {
        for route_val in routes_array {
            if session.ipv4_framed_routes.len() >= NEXTGCORE_MAX_NUM_OF_FRAMED_ROUTES_IN_PDI {
                break;
            }
            if let Bson::String(ref route) = route_val {
                session.ipv4_framed_routes.push(route.clone());
            }
        }
    }

    // Parse IPv6 framed routes
    if let Ok(routes_array) = doc.get_array(NEXTGCORE_IPV6_FRAMED_ROUTES_STRING) {
        for route_val in routes_array {
            if session.ipv6_framed_routes.len() >= NEXTGCORE_MAX_NUM_OF_FRAMED_ROUTES_IN_PDI {
                break;
            }
            if let Bson::String(ref route) = route_val {
                session.ipv6_framed_routes.push(route.clone());
            }
        }
    }

    session
}

/// Get 5GS-specific subscription data for a subscriber (SUPI-based)
///
/// # Arguments
/// * `supi` - Subscriber Permanent Identifier (e.g., "imsi-123456789012345")
///
/// # Returns
/// * `Ok(NextgcoreSubscriptionData)` with 5G subscription data
/// * `Err(DbiError)` on failure
pub fn nextgcore_dbi_subscription_data_5g(supi: &str) -> DbiResult<NextgcoreSubscriptionData> {
    // For 5G, we use the same base subscription data function
    // but could filter for 5G-specific fields
    let mut subscription_data = nextgcore_dbi_subscription_data(supi)?;

    // Mark as 5G subscription
    subscription_data.network_access_mode = 2; // Packet and circuit switched services allowed

    Ok(subscription_data)
}

/// Get policy subscription data for a subscriber
///
/// # Arguments
/// * `supi` - Subscriber Permanent Identifier
///
/// # Returns
/// * `Ok(NextgcoreSubscriptionData)` with policy-related subscription data
/// * `Err(DbiError)` on failure
pub fn nextgcore_dbi_policy_subscription(supi: &str) -> DbiResult<NextgcoreSubscriptionData> {
    let (supi_type, supi_id) = nextgcore_ue_id_key(supi)?;

    let collection = get_subscriber_collection()?;
    let query = doc! { supi_type: &supi_id };

    let document = collection
        .find_one(query, None)?
        .ok_or_else(|| DbiError::SubscriberNotFound(supi.to_string()))?;

    let mut subscription_data = NextgcoreSubscriptionData::new();

    // Parse policy-specific fields
    if let Ok(imsi) = document.get_str(NEXTGCORE_IMSI_STRING) {
        subscription_data.imsi = Some(imsi.to_string());
    }

    // Parse AMBR for policy enforcement
    if let Ok(ambr_doc) = document.get_document(NEXTGCORE_AMBR_STRING) {
        subscription_data.ambr = parse_ambr(ambr_doc);
    }

    // Parse slice data for policy rules
    parse_subscribed_slices(&document, &mut subscription_data);

    Ok(subscription_data)
}

#[cfg(test)]
mod tests {
    use super::*;

    const UNSUPPORTED_UE_IDS: [&str; 4] = ["$x-1", "a.b-1", "-001010000000001", "foo-1"];

    fn is_unsupported<T>(r: DbiResult<T>) -> bool {
        matches!(r, Err(DbiError::UnsupportedUeIdType(_)))
    }

    /// #2782: an SQN that is read as 0 because it is absent or of another type can still be
    /// replaced, else its subscriber is never authenticated.
    #[test]
    fn the_condition_of_an_sqn_update_is_what_was_read_2782() {
        let range = |from: i64, to: i64| {
            doc! { "security.sqn": { "$type": "long", "$gte": from, "$lt": to } }
        };
        assert_eq!(sqn_has_seq_of(0x40), range(0x40, 0x60));
        let other = doc! { "security.sqn": { "$not": { "$type": "long" } } };
        assert_eq!(sqn_has_seq_of(0), doc! { "$or": [range(0, 0x20), other] });
    }

    /// #3910: a type that is absent is not the same as one that cannot be read.
    #[test]
    fn the_type_of_a_session_is_read_or_is_unreadable_3910() {
        use crate::types::session_type::{ABSENT, UNREADABLE};
        for (kind, expected) in [
            (Bson::Int32(5), 5),
            (Bson::Int64(5), 5),
            (Bson::Double(5.0), 5),
            (Bson::Int32(77), 77),
            (Bson::Null, ABSENT),
            (Bson::Int32(0), UNREADABLE),
            (Bson::Double(1.5), UNREADABLE),
            (Bson::Double(f64::NAN), UNREADABLE),
            (Bson::Int64(1 << 32 | 1), UNREADABLE),
            (Bson::Double(4_294_967_297.0), UNREADABLE),
            (Bson::from("5"), UNREADABLE),
            (Bson::from(vec![5]), UNREADABLE),
        ] {
            let read = parse_session(&doc! { "type": kind.clone() });
            assert_eq!(read.session_type, expected, "{kind:?}");
        }
        let read = parse_session(&doc! { "allowed_mac_addresses": Bson::Null });
        assert_eq!(read.session_type, ABSENT);
        assert_eq!(read.allowed_mac_addresses, None);
        assert_eq!(read.allowed_vlan_tags, None);
        let tags = doc! { "allowed_vlan_tags": [{ "vlanTagValue": "0007" }] };
        let tags = parse_session(&tags).allowed_vlan_tags;
        assert_eq!(tags.as_deref(), Some(r#"[{"vlanTagValue":"0007"}]"#));
    }

    /// #3947: only true and false say something. What cannot be read is told apart from "no".
    #[test]
    fn a_session_says_whether_it_needs_a_secondary_authentication_3947() {
        use NextgcoreSecondaryAuth::{Needed, NotNeeded, Unreadable};
        assert_eq!(parse_session(&doc! {}).secondary_auth, NotNeeded);
        for (value, expected) in [
            (Bson::Boolean(true), Needed),
            (Bson::Boolean(false), NotNeeded),
            (Bson::Null, NotNeeded),
            (Bson::from("true"), Unreadable),
            (Bson::from("false"), Unreadable),
            (Bson::from(""), Unreadable),
            (Bson::Int32(1), Unreadable),
            (Bson::Int32(0), Unreadable),
            (Bson::from(vec![true]), Unreadable),
        ] {
            let read = parse_session(&doc! { "secondary_auth": value.clone() });
            assert_eq!(read.secondary_auth, expected, "{value:?}");
        }
    }

    /// #3930: a bit rate that the store has as another kind of number is not 0.
    #[test]
    fn a_bit_rate_is_read_from_each_kind_of_number_3930() {
        let read = |value: Bson, unit: Bson| {
            let rate = doc! { "value": value, "unit": unit };
            let read = parse_ambr(&doc! { "downlink": rate.clone(), "uplink": rate });
            assert_eq!(read.downlink, read.uplink);
            read.downlink
        };
        assert_eq!(read(Bson::Int32(5), Bson::Int32(2)), 5_000_000);
        assert_eq!(read(Bson::Int64(5), Bson::Int64(2)), 5_000_000);
        assert_eq!(read(Bson::Double(5.0), Bson::Double(2.0)), 5_000_000);
        assert_eq!(read(Bson::Int32(5), Bson::Null), 5);
        assert_eq!(read(Bson::Int32(-5), Bson::Int32(2)), 0);
        assert_eq!(read(Bson::from("5"), Bson::Int32(2)), 0);
        assert_eq!(read(Bson::Int32(5), Bson::Int32(77)), u64::MAX);
        assert_eq!(parse_ambr(&doc! {}).downlink, 0);
    }

    /// #3865: only `true` gives the service, and only `false` or nothing leaves it free.
    #[test]
    fn the_short_message_service_of_a_record_3865() {
        use crate::types::NextgcoreSms;
        let of = |document: Document| parse_subscription_document(&document).sms;
        let none = NextgcoreSms::default();
        for document in [
            doc! {},
            doc! { "sms": Bson::Null },
            doc! { "sms": true },
            doc! { "sms": {} },
            doc! { "sms": { "mo": "true", "mt": 1 } },
        ] {
            assert_eq!(of(document.clone()), none, "{document}");
        }
        let both = NextgcoreSms {
            mo: true,
            mt: true,
            ..none
        };
        assert_eq!(of(doc! { "sms": { "mo": true, "mt": true } }), both);
        let free = doc! { "mo": true, "mt": true, "mo_barred": false, "mt_barred": Bson::Null };
        assert_eq!(of(doc! { "sms": free }), both);
        let barred = NextgcoreSms {
            mt: true,
            mo_barred: true,
            mt_barred: true,
            ..none
        };
        let record = doc! { "mt": true, "mo_barred": true, "mt_barred": "yes" };
        assert_eq!(of(doc! { "sms": record }), barred);
    }

    /// #3202: the CAG IDs of each PLMN; what is not one, or not a PLMN, allows nothing.
    #[test]
    fn the_closed_access_groups_of_a_record_are_read_3202() {
        let read = |infos: mongodb::bson::Bson| {
            parse_subscription_document(&doc! { "cag_infos": infos }).cag_infos
        };
        let info = |allowed: &[&str], only| crate::types::NextgcoreCagInfo {
            allowed: allowed.iter().map(|id| id.to_string()).collect(),
            only,
        };
        let infos = read(
            doc! {
                "001-01": { "allowedCagList": ["0000000A", "0000000g", "A", 5, "00000001"] },
                "302-720": { "allowedCagList": [], "cagOnlyIndicator": true },
                "00101": { "allowedCagList": ["00000001"] },
                "001-1": { "allowedCagList": ["00000001"] },
                "001-02": { "cagOnlyIndicator": true },
                "001-03": "00000001",
            }
            .into(),
        );
        let expected = [
            ("001-01", info(&["0000000A", "00000001"], None)),
            ("302-720", info(&[], Some(true))),
        ];
        assert_eq!(
            infos,
            expected.map(|(plmn, i)| (plmn.to_string(), i)).into()
        );
        assert!(read("00000001".into()).is_empty());
        assert!(parse_subscription_document(&doc! {}).cag_infos.is_empty());
    }

    /// #2833: what is not a group ID is left out.
    #[test]
    fn the_groups_of_a_record_are_read_2833() {
        let read = |ids: mongodb::bson::Bson| {
            parse_subscription_document(&doc! { "internal_group_ids": ids }).internal_group_ids
        };
        let (a, b) = (
            "0000000a-001-01-0A",
            "FFFFFFFF-310-410-00112233445566778899",
        );
        let ids = mongodb::bson::bson!([
            a,
            "group-1",
            "0000000a-001-1-0A",
            "0000000a-0a1-01-0A",
            "0000000a-001-0a-0A",
            "0000000g-001-01-0A",
            "0000000a-001-01-0",
            "0000000a-001-01-0A1",
            "0000000a-001-01-0g",
            "0000000a-001-01-",
            "0000000a-001-01-0011223344556677889900",
            "0000000a-001-01-0A-0A",
            7,
            b
        ]);
        assert_eq!(read(ids), [a, b]);
        assert!(read(a.into()).is_empty());
        let none = parse_subscription_document(&doc! {});
        assert!(none.internal_group_ids.is_empty());
    }

    /// #2790: the information for the UE is read as a document and as JSON text.
    #[test]
    fn the_information_for_the_ue_is_read_2790() {
        let read = |document| {
            let data = parse_subscription_document(&document);
            (data.sor_info, data.upu_info)
        };
        let sor = doc! { "steeringContainer": [{ "plmnId": { "mcc": "001", "mnc": "01" } }] };
        let upu = r#"{"upuDataList":[{"routingId":"12"}]}"#;
        let (sor_info, upu_info) = read(doc! { "sor_info": sor, "upu_info": upu });
        let sor = r#"{"steeringContainer":[{"plmnId":{"mcc":"001","mnc":"01"}}]}"#;
        assert_eq!(
            (sor_info.as_deref(), upu_info.as_deref()),
            (Some(sor), Some(upu))
        );
        assert_eq!(read(doc! {}), (None, None));
        assert_eq!(read(doc! { "sor_info": 1, "upu_info": " " }), (None, None));
    }

    /// #3884: the other members of the am-data are read as a document and as JSON text.
    #[test]
    fn the_am_data_of_a_record_is_read_3884() {
        let read = |document| parse_subscription_document(&document).am_data;
        let text = r#"{"rfspIndex":3,"forbiddenAreas":[{"tacs":["000002"]}]}"#;
        let document = doc! { "rfspIndex": 3, "forbiddenAreas": [{ "tacs": ["000002"] }] };
        assert_eq!(read(doc! { "am_data": document }).as_deref(), Some(text));
        assert_eq!(read(doc! { "am_data": text }).as_deref(), Some(text));
        assert_eq!(read(doc! {}), None);
    }

    #[test]
    fn the_slice_groups_of_a_record_are_read_3909() {
        let read = |document| parse_subscription_document(&document);
        let data = read(doc! { "suppress_nssrg": true, "slice": [
            { "sst": 1, "nssrg": ["2", "1", "2"] },
            { "sst": 2, "nssrg": ["", 1, "1"] },
            { "sst": 3, "nssrg": "1" },
            { "sst": 4 },
        ] });
        let groups: Vec<_> = data.slice.iter().map(|s| s.nssrg.clone()).collect();
        assert_eq!(groups, [vec!["2", "1"], vec!["1"], vec![], vec![]]);
        assert_eq!(data.suppress_nssrg, Some(true));
        for (document, suppress) in [
            (doc! { "suppress_nssrg": false }, Some(false)),
            (doc! { "suppress_nssrg": "true" }, None),
            (doc! {}, None),
        ] {
            assert_eq!(read(document).suppress_nssrg, suppress);
        }
    }

    /// Every subscriber lookup and provisioning entry point resolves its
    /// identifier through `nextgcore_ue_id_key`, so an unsupported type prefix is
    /// refused before any store is consulted, whether or not one is configured.
    #[test]
    fn lookup_and_provisioning_reject_unsupported_ue_id_type() {
        let provision = NextgcoreDbiAuthProvision {
            k_hex: "465b5ce8b199b49faa5f0a2ee238a6bc".into(),
            opc_hex: None,
            op_hex: None,
            amf_hex: "8000".into(),
            sqn: 0,
            auth_method: "5G_AKA".into(),
            algorithm_id: None,
            topc_hex: None,
            top_hex: None,
            nswo_allowed: false,
        };
        for id in UNSUPPORTED_UE_IDS {
            assert!(
                is_unsupported(nextgcore_dbi_auth_info(id)),
                "auth_info {id}"
            );
            assert!(
                is_unsupported(nextgcore_dbi_update_sqn(id, 1)),
                "update_sqn {id}"
            );
            assert!(
                is_unsupported(nextgcore_dbi_increment_sqn(id)),
                "increment_sqn {id}"
            );
            assert!(
                is_unsupported(nextgcore_dbi_update_imeisv(id, "0")),
                "update_imeisv {id}"
            );
            assert!(
                is_unsupported(nextgcore_dbi_provision_auth_info(id, &provision)),
                "provision_auth_info {id}"
            );
            assert!(
                is_unsupported(nextgcore_dbi_update_mme(id, "h", "r", false)),
                "update_mme {id}"
            );
            assert!(
                is_unsupported(nextgcore_dbi_subscription_data(id)),
                "subscription_data {id}"
            );
            assert!(
                is_unsupported(nextgcore_dbi_subscription_data_5g(id)),
                "subscription_data_5g {id}"
            );
            assert!(
                is_unsupported(nextgcore_dbi_policy_subscription(id)),
                "policy_subscription {id}"
            );
            assert!(
                is_unsupported(crate::session::nextgcore_dbi_session_data(
                    id, None, "internet"
                )),
                "session_data {id}"
            );
            assert!(
                is_unsupported(crate::ims::nextgcore_dbi_ims_data(id)),
                "ims_data {id}"
            );
        }
    }

    /// The supported types reach the store (or report its absence); they are
    /// never refused as unsupported.
    #[test]
    fn supported_ue_id_types_reach_the_lookup() {
        for id in [
            "imsi-999990000000901",
            "msisdn-999990000901",
            "extid-nobody901@example.org",
            "nai-nobody901@example.org",
        ] {
            assert!(
                !is_unsupported(nextgcore_dbi_auth_info(id)),
                "auth_info {id}"
            );
            assert!(
                !is_unsupported(nextgcore_dbi_subscription_data(id)),
                "subscription_data {id}"
            );
            assert!(
                !is_unsupported(nextgcore_dbi_policy_subscription(id)),
                "policy_subscription {id}"
            );
        }
    }

    /// **nextgsim#480**: the subscriber document's `extid` is read as the
    /// subscriber's External Identifiers, as one string or an array, so udrd can
    /// emit them as `extid-` GPSIs. Without it the field was never read and no
    /// `extid-` GPSI existed anywhere.
    #[test]
    fn parse_external_ids_reads_a_string_or_an_array() {
        let mut one = Document::new();
        one.insert(NEXTGCORE_EXTID_STRING, "ue013@fl.nextg");
        assert_eq!(parse_external_ids(&one), vec!["ue013@fl.nextg"]);

        let mut many = Document::new();
        many.insert(
            NEXTGCORE_EXTID_STRING,
            vec![
                Bson::String("a@realm".into()),
                Bson::Int32(7),
                Bson::String("  ".into()),
                Bson::String("b@realm".into()),
            ],
        );
        assert_eq!(
            parse_external_ids(&many),
            vec!["a@realm", "b@realm"],
            "non-string and blank entries are skipped"
        );

        let capped: Vec<Bson> = (0..NEXTGCORE_MAX_NUM_OF_EXTID + 3)
            .map(|i| Bson::String(format!("u{i}@realm")))
            .collect();
        let mut over = Document::new();
        over.insert(NEXTGCORE_EXTID_STRING, capped);
        assert_eq!(parse_external_ids(&over).len(), NEXTGCORE_MAX_NUM_OF_EXTID);

        assert!(parse_external_ids(&Document::new()).is_empty());
    }

    // ================================================================
    // #264: the per-DNN default marker survives the BSON round trip
    // ================================================================

    /// **#264**: `parse_session` reads `default_dnn_indicator` off the document.
    ///
    /// Provisioning it is useless if the parser drops it, and the drop would be silent:
    /// `udrd` would emit no `defaultDnnIndicator`, `smfd` would fall through to rule 2 or 3
    /// and refuse the DNN-less session, and the operator would see a refusal for a DNN they
    /// had flagged. Both `true` and the absent case are asserted, because absent-is-false is
    /// the migration story for every existing subscriber document.
    #[test]
    fn parse_session_reads_the_default_dnn_indicator() {
        let mut flagged = Document::new();
        flagged.insert(NEXTGCORE_NAME_STRING, "ims");
        flagged.insert(NEXTGCORE_DEFAULT_DNN_INDICATOR_STRING, true);
        assert!(
            parse_session(&flagged).default_dnn_indicator,
            "a provisioned default DNN must reach NextgcoreSession"
        );

        let mut unflagged = Document::new();
        unflagged.insert(NEXTGCORE_NAME_STRING, "internet");
        unflagged.insert(NEXTGCORE_DEFAULT_DNN_INDICATOR_STRING, false);
        assert!(
            !parse_session(&unflagged).default_dnn_indicator,
            "an explicit false must stay false"
        );

        let mut absent = Document::new();
        absent.insert(NEXTGCORE_NAME_STRING, "internet");
        assert!(
            !parse_session(&absent).default_dnn_indicator,
            "and an EXISTING document with no such key must default to false, which is what \
             makes #264 additive: every subscriber provisioned before it keeps behaving as it \
             did"
        );
        assert_eq!(
            parse_session(&absent).name.as_deref(),
            Some("internet"),
            "control: the rest of the session still parses, so the assertion above cannot \
             pass by the parse having failed"
        );
    }

    /// The SLICE-level default flag and the per-DNN one are different fields.
    ///
    /// They are one word apart in Mongo (`default_indicator` on the slice,
    /// `default_dnn_indicator` on the session) and answer different questions -- which slice
    /// a UE gets when it asks for none, versus which DNN inside that slice. A parser that
    /// read one key for both would look correct on any single-slice single-DNN subscriber,
    /// which is every subscriber in this tree's E2E.
    #[test]
    fn the_slice_default_and_the_dnn_default_are_not_the_same_key() {
        let mut session = Document::new();
        session.insert(NEXTGCORE_NAME_STRING, "internet");
        // The SLICE's key, on the SESSION document: must be ignored here.
        session.insert(NEXTGCORE_DEFAULT_INDICATOR_STRING, true);
        assert!(
            !parse_session(&session).default_dnn_indicator,
            "the slice-level `default_indicator` must not set the per-DNN flag"
        );
        assert_ne!(
            NEXTGCORE_DEFAULT_INDICATOR_STRING, NEXTGCORE_DEFAULT_DNN_INDICATOR_STRING,
            "and the two constants must stay distinct"
        );
    }

    fn slices(slice: Document) -> NextgcoreSubscriptionData {
        let mut data = NextgcoreSubscriptionData::new();
        parse_subscribed_slices(&doc! { NEXTGCORE_SLICE_STRING: [slice] }, &mut data);
        assert_eq!(data.num_of_slice, data.slice.len());
        data
    }

    /// **#1514**: a subscriber slice stored without an `sd` reads back as "no SD" (FFFFFF, TS
    /// 23.003 clause 28.4.2), not as SD 000000, so consumers render `{sst: 1}` and not
    /// `{sst: 1, sd: "000000"}`. A stored SD of 000000 is a real SD and keeps it.
    #[test]
    fn a_slice_stored_without_an_sd_reads_back_as_no_sd() {
        for (slice, sd) in [
            (doc! { "sst": 1 }, None),
            (doc! { "sst": 1, "sd": Bson::Null }, None),
            (doc! { "sst": 1, "sd": "" }, None),
            (doc! { "sst": 1, "sd": "000000" }, Some(0)),
            (doc! { "sst": 1, "sd": "0A0b0C" }, Some(0x0a0b0c)),
        ] {
            let data = slices(slice);
            assert_eq!(data.slice[0].s_nssai, NextgcoreSNssai::new(1, sd));
            assert_eq!(data.slice[0].s_nssai.has_sd(), sd.is_some());
            assert!(data.slice_remarks.is_empty() && data.slices_with_wrong_sd.is_empty());
        }
    }

    /// #3974: fewer than six digits have leading zeros, as in release 0.1.0, and a remark says
    /// what was read. A slice with any other `sd` is no slice of 5GS, and never the one without
    /// an SD ("0100001" was SD 100001 in 0.1.0, another slice).
    #[test]
    fn an_sd_that_is_not_six_hex_digits_makes_no_other_slice_3974() {
        for (sd, read) in [
            ("A", 0xa),
            ("1", 1),
            ("00001", 1),
            ("0", 0),
            ("fFfF", 0xffff),
        ] {
            let data = slices(doc! { "sst": 1, "sd": sd });
            assert_eq!(data.slice[0].s_nssai, NextgcoreSNssai::new(1, Some(read)));
            assert!(data.slices_with_wrong_sd.is_empty());
            let want = format!(
                "slice with sst 1: its sd {sd:?} has not six hex digits; read as {read:06x}"
            );
            assert_eq!(data.slice_remarks, [want]);
        }
        let session = vec![doc! { "name": "internet" }];
        for bad in [
            "zz", "not-hex", "+1", "+00001", "0100001", " 00001", "00001 ", " ", "0x1",
        ] {
            let data = slices(doc! { "sst": 1, "sd": bad, "session": session.clone() });
            assert_eq!(data.num_of_slice, 0, "{bad:?}");
            assert_eq!(data.all_slices().count(), 1);
            let apn = &data.all_slices().next().unwrap().session[0];
            assert_eq!(apn.name.as_deref(), Some("internet"));
            let want = format!(
                "slice with sst 1: its sd {bad:?} is not six hex digits; the slice is not served"
            );
            assert_eq!(data.slice_remarks, [want]);
        }
        // Decimal or hexadecimal: nobody can tell.
        let number = slices(doc! { "sst": 1, "sd": 10 });
        assert_eq!((number.num_of_slice, number.slice_remarks.len()), (0, 1));
        // A long text is not logged whole.
        let long = slices(doc! { "sst": 1, "sd": "é".repeat(500) });
        assert!(long.slice_remarks[0].len() < 120);
    }

    #[test]
    fn a_slice_without_a_right_sst_is_left_out_with_a_remark_3974() {
        for slice in [
            doc! { "sd": "000001" },
            doc! { "sst": "1" },
            doc! { "sst": 257 },
            doc! { "sst": -1 },
            doc! { "sst": 1.5 },
        ] {
            let data = slices(slice);
            assert_eq!(data.all_slices().count(), 0);
            let want = "a slice without an sst from 0 to 255 is not served";
            assert_eq!(data.slice_remarks, [want]);
        }
        // The mongo shell writes them so.
        for sst in [Bson::Double(2.0), Bson::Int64(2)] {
            let data = slices(doc! { "sst": sst });
            assert_eq!(data.slice[0].s_nssai, NextgcoreSNssai::new(2, None));
            assert!(data.slice_remarks.is_empty());
        }
    }

    /// #3974: a record without slices has no remark, and one whose slices are no such list has.
    #[test]
    fn slices_that_are_no_list_of_documents_have_a_remark_3974() {
        for (record, remarks) in [
            (doc! {}, 0),
            (doc! { "slice": Bson::Null }, 0),
            (doc! { "slice": [] }, 0),
            (doc! { "slice": { "sst": 1 } }, 1),
            (doc! { "slice": "1" }, 1),
            (doc! { "slice": [1, "2"] }, 2),
        ] {
            let mut data = NextgcoreSubscriptionData::new();
            parse_subscribed_slices(&record, &mut data);
            assert_eq!(data.all_slices().count(), 0);
            assert_eq!(data.slice_remarks.len(), remarks, "{record:?}");
        }
    }

    /// The session-data read and the subscription read agree on the SD of every stored
    /// shape (#1514). The session read never returns the SD; it uses it to match a
    /// requested S-NSSAI, where a slice with no SD matches any SD and one with an SD
    /// matches only that SD. So for each stored shape, the SD the subscription read
    /// returns predicts which requested SDs the session read matches.
    #[test]
    fn the_subscription_read_and_the_session_read_agree_on_the_sd() {
        let session = doc! { NEXTGCORE_NAME_STRING: "internet" };
        let shapes = [
            doc! { NEXTGCORE_SST_STRING: 1 },
            doc! { NEXTGCORE_SST_STRING: 1, NEXTGCORE_SD_STRING: "000000" },
            doc! { NEXTGCORE_SST_STRING: 1, NEXTGCORE_SD_STRING: "000001" },
            doc! { NEXTGCORE_SST_STRING: 1, NEXTGCORE_SD_STRING: "ffffff" },
            doc! { NEXTGCORE_SST_STRING: 1, NEXTGCORE_SD_STRING: "x" },
            doc! { NEXTGCORE_SST_STRING: 1, NEXTGCORE_SD_STRING: "1" },
            doc! { NEXTGCORE_SST_STRING: 1, NEXTGCORE_SD_STRING: "0000001" },
            doc! { NEXTGCORE_SST_STRING: 1, NEXTGCORE_SD_STRING: 7 },
        ];
        for shape in shapes {
            let subscribed = slices(shape.clone()).slice.first().map(|s| s.s_nssai);
            let mut slice = shape.clone();
            slice.insert(
                NEXTGCORE_SESSION_STRING,
                vec![Bson::Document(session.clone())],
            );
            let document = doc! { NEXTGCORE_SLICE_STRING: [Bson::Document(slice)] };
            for requested_sd in [0x000000, 0x000001, 0x0a0b0c] {
                let requested = NextgcoreSNssai::new(1, Some(requested_sd));
                let session_matches = crate::session::session_data_from_document(
                    &document,
                    "999990000001514",
                    Some(&requested),
                    "internet",
                )
                .is_ok();
                let predicted = subscribed.is_some_and(|s| !s.has_sd() || s.sd.v == requested_sd);
                assert_eq!(
                    session_matches, predicted,
                    "stored {shape:?}, requested SD {requested_sd:06x}: the subscription read \
                     says {subscribed:?}"
                );
            }
        }
    }

    // 3GPP TS 35.208 Test Set 1, mirroring the constants in
    // nextgcore-crypt/src/milenage.rs so the expected OPc is anchored to the
    // published vectors rather than to our own output.
    const K1_HEX: &str = "465b5ce8b199b49faa5f0a2ee238a6bc";
    const OP1_HEX: &str = "cdc202d5123e20f62b6d676ac72cb318";
    const OPC1_HEX: &str = "cd63cb71954a9f4e48a5994e37a02baf";

    fn security_doc(fields: &[(&str, &str)]) -> Document {
        let mut d = Document::new();
        for (k, v) in fields {
            d.insert(*k, *v);
        }
        d
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// OP-only provisioning must yield the DERIVED OPc, never the raw OP.
    ///
    /// This is the #86 defect: nextgcore-udrd emitted
    /// `if use_opc { opc } else { op }` into `encOpcKey`, so an OP-only
    /// subscriber had MILENAGE driven with OP where TS 33.501 §6.1 requires
    /// OPc, and 5G-AKA failed for that subscriber.
    #[test]
    fn test_op_only_derives_opc_and_never_serves_raw_op() {
        let doc = security_doc(&[(NEXTGCORE_K_STRING, K1_HEX), (NEXTGCORE_OP_STRING, OP1_HEX)]);
        let info = parse_auth_info(&doc, "imsi-001010000000001");

        assert!(
            info.use_opc,
            "use_opc must be set once OPc is derived, so consumers take the OPc arm"
        );
        assert_eq!(
            hex(&info.opc),
            OPC1_HEX,
            "opc must be the TS 35.208 Set-1 derived value OPc = OP XOR E_K(OP)"
        );
        assert_ne!(
            hex(&info.opc),
            OP1_HEX,
            "serving the raw OP as OPc is the authentication-breaking bug"
        );
        // The UDR's encOpcKey expression must now select the derived OPc.
        let served = if info.use_opc { &info.opc } else { &info.op };
        assert_eq!(hex(served), OPC1_HEX);
    }

    /// An explicitly provisioned OPc is served verbatim and never re-derived.
    #[test]
    fn test_provisioned_opc_is_not_rederived() {
        let doc = security_doc(&[
            (NEXTGCORE_K_STRING, K1_HEX),
            (NEXTGCORE_OPC_STRING, OPC1_HEX),
            // Both present: provisioning must win over derivation.
            (NEXTGCORE_OP_STRING, OP1_HEX),
        ]);
        let info = parse_auth_info(&doc, "imsi-001010000000002");

        assert!(info.use_opc);
        assert_eq!(
            hex(&info.opc),
            OPC1_HEX,
            "a provisioned OPc must pass through untouched"
        );
    }

    /// A record with neither OPc nor OP leaves use_opc false: there is nothing
    /// to derive from, and inventing key material would be worse than failing.
    #[test]
    fn test_no_key_material_leaves_use_opc_false() {
        let doc = security_doc(&[(NEXTGCORE_K_STRING, K1_HEX)]);
        let info = parse_auth_info(&doc, "imsi-001010000000003");
        assert!(!info.use_opc);
        assert_eq!(info.opc, [0u8; NEXTGCORE_KEY_LEN]);
    }

    /// #2657: only a stored `true` allows NSWO (TS 29.505 Table 5.4.2.2-1).
    #[test]
    fn nswo_is_not_allowed_without_the_permission_2657() {
        let allowed = |more: Option<mongodb::bson::Bson>| {
            let mut doc = security_doc(&[(NEXTGCORE_K_STRING, K1_HEX)]);
            if let Some(more) = more {
                doc.insert("nswoAllowed", more);
            }
            parse_auth_info(&doc, "imsi-001010000000005").nswo_allowed
        };
        assert!(allowed(Some(true.into())));
        for other in [
            None,
            Some(false.into()),
            Some("true".into()),
            Some(1.into()),
        ] {
            assert!(!allowed(other.clone()), "{other:?}");
        }
    }

    /// `op` stays populated after derivation: it is no longer used for AKA, but
    /// zeroing it would be an unrelated behaviour change for other readers.
    #[test]
    fn test_op_is_retained_after_derivation() {
        let doc = security_doc(&[(NEXTGCORE_K_STRING, K1_HEX), (NEXTGCORE_OP_STRING, OP1_HEX)]);
        let info = parse_auth_info(&doc, "imsi-001010000000004");
        assert_eq!(hex(&info.op), OP1_HEX);
    }
}
