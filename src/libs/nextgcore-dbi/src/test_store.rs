//! In-memory subscriber store for hermetic unit tests (WSB-6).
//!
//! Test-only backend (`cfg(any(test, feature = "test-helpers"))`) that lets NF
//! crates exercise their **real** Nudr handlers without a MongoDB instance.
//! When `enable`d, the `subscription` module's authentication-data
//! functions (`nextgcore_dbi_auth_info`, `nextgcore_dbi_update_sqn`,
//! `nextgcore_dbi_increment_sqn`, `nextgcore_dbi_provision_auth_info`)
//! operate on this store instead of the global MongoDB singleton.
//!
//! The store is a **faithful mirror** of the MongoDB semantics — in
//! particular `inc_sqn` reproduces `nextgcore_dbi_increment_sqn`'s
//! `+32` (one IND-aware SEQ step, indLength = 5) followed by the 48-bit
//! mask.  This faithfulness is what makes the WSB-6 PATCH-exactness test
//! falsifiable: reintroducing a UDR-side `increment_sqn` side effect makes
//! the stored SQN visibly drift by +32 and the test fail.
//!
//! Never compiled into production builds: the `test-helpers` feature is only
//! enabled from `[dev-dependencies]` of NF crates.

use std::collections::HashMap;
use std::sync::Mutex;

use crate::mongoc::{DbiError, DbiResult};
use crate::subscription::{NextgcoreDbiAuthInfo, NextgcoreDbiAuthProvision};
use crate::types::{nextgcore_ascii_to_hex, NEXTGCORE_MAX_SQN};

/// Serialises every test that enables, disables or depends on whether this store
/// is enabled (#1686). Declared beside the store it guards, so every test module of
/// a crate takes the same lock: udrd's `test_varueid_routing`, which asserts the
/// no-DB 404, held none while a WSB-6 test had the store enabled, and saw a 500
/// (an enabled store answers an unprovisioned SUPI differently). Take it before
/// [`enable`] and hold it until [`disable`]; a test that asserts the store is off
/// takes it too. A tokio mutex, as the holders are async tests that hold it across
/// `.await` (sync tests take it with `blocking_lock()`).
pub static TEST_STORE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// `None` = store disabled (production Mongo path is used).
static STORE: Mutex<Option<HashMap<String, NextgcoreDbiAuthInfo>>> = Mutex::new(None);

/// One subscriber's GPSIs in the identity mirror: MSISDN BCD digits
/// (`subscriber.msisdn`) and External Identifiers (`subscriber.extid`,
/// nextgsim#480).
#[derive(Debug, Clone, Default)]
struct Identities {
    msisdns: Vec<String>,
    external_ids: Vec<String>,
}

/// Subscriber identity mirror: SUPI -> the subscriber's GPSIs. Separate from
/// [`STORE`] because the identity documents and the authentication documents are
/// provisioned independently, exactly as they are in Mongo (`subscriber.msisdn`
/// vs `subscriber.security`).
static IDENTITIES: Mutex<Option<HashMap<String, Identities>>> = Mutex::new(None);

/// Subscriber DOCUMENT mirror (#1383): SUPI -> the subscriber's MongoDB document, as
/// a test provisioned it. Answers `nextgcore_dbi_session_data`, which then runs the
/// SAME slice/DNN match and `parse_session_data` it runs over a Mongo document, so a
/// test seeds the real shape rather than a pre-parsed result. Separate from [`STORE`]
/// for the reason [`IDENTITIES`] is: enabling one must not change what the others see.
static DOCUMENTS: Mutex<Option<HashMap<String, mongodb::bson::Document>>> = Mutex::new(None);

/// Mirror of the collection of [`crate::given_slices`].
static GIVEN_SLICES: Mutex<Option<HashMap<String, crate::given_slices::GivenSlices>>> =
    Mutex::new(None);

/// Mirror of the collection of [`crate::ims_registration`].
static IMS_REGISTRATIONS: Mutex<Option<HashMap<String, crate::ims_registration::ImsRegistration>>> =
    Mutex::new(None);

/// `None` when the subscribers are not in this store.
pub(crate) fn ims_registrations<T>(
    run: impl FnOnce(&mut HashMap<String, crate::ims_registration::ImsRegistration>) -> T,
) -> Option<T> {
    if !documents_active() {
        return None;
    }
    let mut all = IMS_REGISTRATIONS.lock().unwrap();
    Some(run(all.get_or_insert_with(HashMap::new)))
}

/// How many times [`crate::given_slices`] was written here.
pub static GIVEN_SLICES_WRITES: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// `None` when the subscribers are not in this store.
pub(crate) fn given_slices<T>(
    run: impl FnOnce(&mut HashMap<String, crate::given_slices::GivenSlices>) -> T,
) -> Option<T> {
    if !identities_active() && !documents_active() {
        return None;
    }
    let mut all = GIVEN_SLICES.lock().unwrap();
    Some(run(all.get_or_insert_with(HashMap::new)))
}

/// Enable the in-memory store. Idempotent: an already-enabled store keeps its
/// contents so parallel tests (using distinct SUPIs) do not clobber each other.
pub fn enable() {
    let mut guard = STORE.lock().unwrap();
    if guard.is_none() {
        *guard = Some(HashMap::new());
    }
}

/// Disable the store (subsequent calls hit the real MongoDB path again).
pub fn disable() {
    *STORE.lock().unwrap() = None;
    *IDENTITIES.lock().unwrap() = None;
    *DOCUMENTS.lock().unwrap() = None;
    *GIVEN_SLICES.lock().unwrap() = None;
    *IMS_REGISTRATIONS.lock().unwrap() = None;
}

/// Provision a subscriber's MongoDB document (the `subscribers` collection shape:
/// `slice: [{ sst, sd?, session: [{ name, qos, ambr, .. }] }]`), so the session-data
/// read answers from it without MongoDB. Upserts; other SUPIs are untouched, so
/// parallel tests with distinct SUPIs do not clobber each other.
pub fn provision_subscriber_document(supi: &str, document: mongodb::bson::Document) {
    DOCUMENTS
        .lock()
        .unwrap()
        .get_or_insert_with(HashMap::new)
        .insert(supi.to_string(), document);
}

/// Remove what [`provision_subscriber_document`] put there. The store stays in use.
pub fn remove_subscriber_document(supi: &str) {
    if let Some(all) = DOCUMENTS.lock().unwrap().as_mut() {
        all.remove(supi);
    }
}

/// Provision a subscriber's Subscribed S-NSSAIs (#1501): `(sst, sd)` with `sd`
/// as Mongo stores it, six hex digits. Writes the `slice` array of the
/// subscriber's document (replacing any earlier one, other keys kept) and makes
/// sure the subscriber exists in the identity mirror (its GPSIs kept), so
/// `nextgcore_dbi_subscription_data` lists exactly these slices. The slices go
/// through the Mongo parser, so an `sd` of `None` reads back as that parser
/// reads an SD-less slice (see #1514).
pub fn provision_subscriber_slices(supi: &str, slices: &[(u8, Option<&str>)]) {
    enable();
    IDENTITIES
        .lock()
        .unwrap()
        .get_or_insert_with(HashMap::new)
        .entry(supi.to_string())
        .or_default();
    let slice: Vec<mongodb::bson::Bson> = slices
        .iter()
        .map(|(sst, sd)| {
            let mut entry = mongodb::bson::doc! { "sst": i32::from(*sst) };
            if let Some(sd) = sd {
                entry.insert("sd", *sd);
            }
            mongodb::bson::Bson::Document(entry)
        })
        .collect();
    DOCUMENTS
        .lock()
        .unwrap()
        .get_or_insert_with(HashMap::new)
        .entry(supi.to_string())
        .or_default()
        .insert("slice", slice);
}

/// Whether any subscriber document has been provisioned.
pub(crate) fn documents_active() -> bool {
    DOCUMENTS.lock().unwrap().is_some()
}

/// Mirror of the `{ <idType>: <idValue> }` `find_one` over the `subscribers`
/// collection: the provisioned document whose SUPI has the same identity value,
/// else `SubscriberNotFound`, as Mongo answers an unknown subscriber.
pub(crate) fn subscriber_document(supi: &str) -> DbiResult<mongodb::bson::Document> {
    let value = crate::types::nextgcore_id_get_value(supi)
        .ok_or_else(|| DbiError::InvalidSupi(supi.to_string()))?;
    DOCUMENTS
        .lock()
        .unwrap()
        .as_ref()
        .and_then(|m| {
            m.iter()
                .find(|(k, _)| {
                    crate::types::nextgcore_id_get_value(k).as_deref() == Some(value.as_str())
                })
                .map(|(_, d)| d.clone())
        })
        .ok_or_else(|| DbiError::SubscriberNotFound(supi.to_string()))
}

/// Mirror of a `find_one` over the `subscribers` collection.
pub(crate) fn find_document(
    wanted: impl Fn(&mongodb::bson::Document) -> bool,
) -> Option<mongodb::bson::Document> {
    let all = DOCUMENTS.lock().unwrap();
    all.as_ref()?.values().find(|one| wanted(one)).cloned()
}

/// Provision a subscriber's identities (SUPI + its MSISDN GPSIs), so a handler
/// that resolves identities — `identity-data`, `am-data`'s `gpsis` — can be
/// exercised without MongoDB. `msisdns` are BCD digit strings, i.e. the value
/// inside a `msisdn-<digits>` GPSI. Enables the store if it is not already on.
pub fn provision_subscriber(supi: &str, msisdns: &[&str]) {
    provision_subscriber_with_external_ids(supi, msisdns, &[]);
}

/// [`provision_subscriber`] with the subscriber's External Identifiers too
/// (`username@realm`, the value inside an `extid-<value>` GPSI; nextgsim#480).
pub fn provision_subscriber_with_external_ids(supi: &str, msisdns: &[&str], external_ids: &[&str]) {
    enable();
    let mut guard = IDENTITIES.lock().unwrap();
    let map = guard.get_or_insert_with(HashMap::new);
    map.insert(
        supi.to_string(),
        Identities {
            msisdns: msisdns.iter().map(|m| m.to_string()).collect(),
            external_ids: external_ids.iter().map(|e| e.to_string()).collect(),
        },
    );
}

/// Whether the store is currently enabled.
pub fn active() -> bool {
    STORE.lock().unwrap().is_some()
}

/// Exact stored SQN for a subscriber — no IND-zeroing, no masking beyond what
/// the write operations themselves applied. `None` when the store is disabled
/// or the subscriber does not exist.
pub fn stored_sqn(supi: &str) -> Option<u64> {
    STORE
        .lock()
        .unwrap()
        .as_ref()
        .and_then(|m| m.get(supi))
        .map(|a| a.sqn)
}

/// Mirror of `nextgcore_dbi_subscription_data`'s identity lookup.
///
/// Faithful to the Mongo query, which is `{ <idType>: <idValue> }` over a single
/// subscriber document — so a `msisdn-` identifier resolves the SAME subscriber
/// as its `imsi-`. That reverse direction is what makes the UDR's
/// `identity-data` resource able to answer GPSI-to-SUPI at all.
pub(crate) fn subscription_data(id: &str) -> DbiResult<crate::types::NextgcoreSubscriptionData> {
    let value = crate::types::nextgcore_id_get_value(id)
        .ok_or_else(|| DbiError::InvalidSupi(id.to_string()))?;
    // `{extid: <value>}` reads only the `extid` field in Mongo, so an `extid-`
    // identifier matches only External Identifiers (and nothing else matches
    // them).
    let by_extid = crate::types::nextgcore_id_get_type(id).as_deref()
        == Some(crate::types::NEXTGCORE_EXTID_STRING);
    let identity = IDENTITIES.lock().unwrap().as_ref().and_then(|map| {
        map.iter()
            .find(|(supi, ids)| {
                if by_extid {
                    ids.external_ids.iter().any(|e| e == &value)
                } else {
                    crate::types::nextgcore_id_get_value(supi).as_deref() == Some(value.as_str())
                        || ids.msisdns.iter().any(|m| m == &value)
                }
            })
            .map(|(supi, ids)| (supi.clone(), ids.clone()))
    }); // IDENTITIES is released here: never held while taking DOCUMENTS

    // One subscriber, one Mongo document: the provisioned document (#1383, #1501,
    // #1526) is parsed by the Mongo parser, so it supplies every field it carries
    // (`ambr`, `slice`, ...), and the identity, when provisioned, answers the
    // identity fields on top of it. Neither hides the other.
    let supi = identity
        .as_ref()
        .map(|(supi, _)| supi.clone())
        .unwrap_or_else(|| id.to_string());
    let document = if by_extid && identity.is_none() {
        None
    } else {
        subscriber_document(&supi).ok()
    };
    if identity.is_none() && document.is_none() {
        return Err(DbiError::SubscriberNotFound(id.to_string()));
    }
    let mut data = document
        .as_ref()
        .map(crate::subscription::parse_subscription_document)
        .unwrap_or_else(crate::types::NextgcoreSubscriptionData::new);
    if let Some((supi, ids)) = identity {
        data.imsi = crate::types::nextgcore_id_get_value(&supi);
        data.msisdn = ids
            .msisdns
            .iter()
            .map(|bcd| {
                let mut msisdn = crate::types::NextgcoreMsisdn::default();
                msisdn.bcd = bcd.clone();
                msisdn
            })
            .collect();
        data.num_of_msisdn = data.msisdn.len();
        data.external_ids = ids.external_ids;
    }
    Ok(data)
}

/// Whether any subscriber identity has been provisioned. Used to decide whether
/// the identity mirror should answer at all, so enabling the store for the
/// authentication tests does not change what the identity handlers see.
pub(crate) fn identities_active() -> bool {
    IDENTITIES.lock().unwrap().is_some()
}

/// Mirror of `nextgcore_dbi_auth_info` against the in-memory store.
pub(crate) fn auth_info(supi: &str) -> DbiResult<NextgcoreDbiAuthInfo> {
    STORE
        .lock()
        .unwrap()
        .as_ref()
        .and_then(|m| m.get(supi).cloned())
        .ok_or_else(|| DbiError::SubscriberNotFound(supi.to_string()))
}

/// Mirror of `nextgcore_dbi_update_sqn`: store exactly the written value.
pub(crate) fn update_sqn(supi: &str, sqn: u64) -> DbiResult<()> {
    let mut guard = STORE.lock().unwrap();
    let map = guard.as_mut().expect("test store enabled");
    let entry = map
        .get_mut(supi)
        .ok_or_else(|| DbiError::SubscriberNotFound(supi.to_string()))?;
    entry.sqn = sqn;
    Ok(())
}

/// Mirror of `nextgcore_dbi_update_sqn_since`, for the SEQ whose lowest SQN is `first`.
pub(crate) fn update_sqn_since(supi: &str, first: u64, sqn: u64) -> DbiResult<bool> {
    let mut guard = STORE.lock().unwrap();
    let map = guard.as_mut().expect("test store enabled");
    let Some(entry) = map.get_mut(supi) else {
        return Ok(false);
    };
    let unchanged = (first..first + 0x20).contains(&entry.sqn);
    if unchanged {
        entry.sqn = sqn;
    }
    Ok(unchanged)
}

/// Mirror of `nextgcore_dbi_increment_sqn`: `+32` (one IND-aware SEQ step)
/// then 48-bit mask — byte-for-byte the MongoDB `$inc` + `$bit` behavior.
pub(crate) fn inc_sqn(supi: &str) -> DbiResult<()> {
    let mut guard = STORE.lock().unwrap();
    let map = guard.as_mut().expect("test store enabled");
    let entry = map
        .get_mut(supi)
        .ok_or_else(|| DbiError::SubscriberNotFound(supi.to_string()))?;
    entry.sqn = (entry.sqn.wrapping_add(32)) & NEXTGCORE_MAX_SQN;
    Ok(())
}

/// Mirror of `nextgcore_dbi_provision_auth_info`: upsert the security
/// sub-document. Returns `Ok(true)` when the subscriber was created.
pub(crate) fn provision_auth_info(supi: &str, p: &NextgcoreDbiAuthProvision) -> DbiResult<bool> {
    let mut guard = STORE.lock().unwrap();
    let map = guard.as_mut().expect("test store enabled");
    let created = !map.contains_key(supi);
    let entry = map.entry(supi.to_string()).or_default();
    nextgcore_ascii_to_hex(&p.k_hex, &mut entry.k);
    nextgcore_ascii_to_hex(&p.amf_hex, &mut entry.amf);
    if let Some(opc) = &p.opc_hex {
        entry.use_opc = true;
        nextgcore_ascii_to_hex(opc, &mut entry.opc);
    }
    if let Some(op) = &p.op_hex {
        nextgcore_ascii_to_hex(op, &mut entry.op);
    }
    entry.sqn = p.sqn;
    entry.authentication_method = p.auth_method.clone();
    entry.nswo_allowed = p.nswo_allowed;
    if let Some(id) = &p.algorithm_id {
        entry.algorithm_id = id.clone();
    }
    Ok(created)
}

#[cfg(test)]
mod tests {
    //! Faithfulness tests (WSB-6): the mirror must reproduce the MongoDB
    //! semantics exactly — in particular the `+32` (one SEQ step) increment
    //! plus 48-bit mask — otherwise the udrd PATCH-exactness tests lose
    //! their falsifiability.
    //!
    //! Exercised through the PUBLIC `subscription` functions so the
    //! store-diversion hooks themselves are covered.

    use crate::subscription::{
        nextgcore_dbi_auth_info, nextgcore_dbi_increment_sqn, nextgcore_dbi_provision_auth_info,
        nextgcore_dbi_update_sqn, NextgcoreDbiAuthProvision,
    };
    use crate::types::NEXTGCORE_MAX_SQN;

    fn provision(supi: &str, sqn: u64) {
        super::enable();
        let created = nextgcore_dbi_provision_auth_info(
            supi,
            &NextgcoreDbiAuthProvision {
                k_hex: "465b5ce8b199b49faa5f0a2ee238a6bc".into(),
                opc_hex: Some("e8ed289deba952e4283b54e88e6183ca".into()),
                op_hex: None,
                amf_hex: "8000".into(),
                sqn,
                auth_method: "5G_AKA".into(),
                algorithm_id: None,
                topc_hex: None,
                top_hex: None,
                nswo_allowed: false,
            },
        )
        .expect("provision");
        assert!(created, "first provision must create");
    }

    #[test]
    fn update_sqn_stores_exact_value_and_increment_mirrors_plus_32() {
        let supi = "imsi-999990000000701";
        provision(supi, 0x20);
        assert_eq!(super::stored_sqn(supi), Some(0x20));

        // update_sqn: exactly the written value, no side effects.
        nextgcore_dbi_update_sqn(supi, 0xA0C5).expect("update");
        assert_eq!(super::stored_sqn(supi), Some(0xA0C5));
        assert_eq!(
            nextgcore_dbi_auth_info(supi).expect("auth_info").sqn,
            0xA0C5
        );

        // increment_sqn: +32 (one IND-aware SEQ step), mirroring Mongo's
        // `$inc: 32` + `$bit and MAX_SQN`.
        nextgcore_dbi_increment_sqn(supi).expect("increment");
        assert_eq!(super::stored_sqn(supi), Some(0xA0C5 + 32));
    }

    #[test]
    fn increment_sqn_wraps_at_48_bits_like_mongo() {
        let supi = "imsi-999990000000702";
        provision(supi, NEXTGCORE_MAX_SQN); // 0xFFFF_FFFF_FFFF
        nextgcore_dbi_increment_sqn(supi).expect("increment");
        // (MAX + 32) & MAX == 31: identical to `$inc` then `$bit and`.
        assert_eq!(super::stored_sqn(supi), Some(31));
    }

    #[test]
    fn second_provision_updates_instead_of_creating() {
        let supi = "imsi-999990000000703";
        provision(supi, 0x20);
        let created = nextgcore_dbi_provision_auth_info(
            supi,
            &NextgcoreDbiAuthProvision {
                k_hex: "465b5ce8b199b49faa5f0a2ee238a6bc".into(),
                opc_hex: None,
                op_hex: None,
                amf_hex: "8000".into(),
                sqn: 0x40,
                auth_method: "5G_AKA".into(),
                algorithm_id: None,
                topc_hex: None,
                top_hex: None,
                nswo_allowed: false,
            },
        )
        .expect("re-provision");
        assert!(!created, "existing subscriber must be updated, not created");
        assert_eq!(super::stored_sqn(supi), Some(0x40));
    }
    /// #1501: provisioned Subscribed S-NSSAIs come back from the subscription read,
    /// through the Mongo parser (SD hex included), for the SUPI and for its GPSI;
    /// a subscriber provisioned without slices lists none.
    #[test]
    fn provisioned_subscribed_snssais_answer_the_subscription_read() {
        use crate::subscription::nextgcore_dbi_subscription_data;

        let supi = "imsi-999990000001501";
        super::provision_subscriber(supi, &["999991501"]);
        super::provision_subscriber_slices(supi, &[(1, Some("010203")), (2, Some("0a0b0c"))]);
        for id in [supi, "msisdn-999991501"] {
            let data = nextgcore_dbi_subscription_data(id).expect("provisioned subscriber");
            let got: Vec<(u8, u32)> = data
                .slice
                .iter()
                .map(|s| (s.s_nssai.sst, s.s_nssai.sd.v))
                .collect();
            assert_eq!(got, vec![(1, 0x010203), (2, 0x0a0b0c)], "{id}");
            assert_eq!(data.num_of_slice, 2);
            // The GPSI provisioned first is kept.
            assert_eq!(data.msisdn.len(), 1, "{id}");
        }

        let bare = "imsi-999990000001502";
        super::provision_subscriber(bare, &[]);
        let data = nextgcore_dbi_subscription_data(bare).expect("provisioned subscriber");
        assert!(data.slice.is_empty());
    }

    /// #1383: the document mirror answers `nextgcore_dbi_session_data` through the
    /// REAL slice/DNN match and parser -- a provisioned 5QI and AMBR come back as the
    /// Mongo path would parse them, another DNN is `SessionNotFound`, an unknown
    /// subscriber `SubscriberNotFound`, and an empty SUPI still `InvalidSupi`.
    #[test]
    fn a_provisioned_subscriber_document_answers_the_session_data_read() {
        use crate::mongoc::DbiError;
        use crate::session::nextgcore_dbi_session_data;
        use crate::types::NextgcoreSNssai;
        use mongodb::bson::doc;

        let supi = "imsi-999990000001383";
        super::provision_subscriber_document(
            supi,
            doc! {
                "imsi": "999990000001383",
                "slice": [{
                    "sst": 1,
                    "session": [{
                        "name": "internet",
                        "qos": { "index": 7, "arp": { "priority_level": 3,
                            "pre_emption_capability": 1, "pre_emption_vulnerability": 1 } },
                        "ambr": { "downlink": { "value": 20, "unit": 2 },
                                  "uplink": { "value": 10, "unit": 2 } },
                    }],
                }],
            },
        );
        let s_nssai = NextgcoreSNssai::new(1, None);
        let got = nextgcore_dbi_session_data(supi, Some(&s_nssai), "internet")
            .expect("the provisioned session");
        assert_eq!(got.session.qos.index, 7);
        assert_eq!(got.session.qos.arp.priority_level, 3);
        assert_eq!(got.session.ambr.uplink, 10_000_000);
        assert_eq!(got.session.ambr.downlink, 20_000_000);

        assert!(matches!(
            nextgcore_dbi_session_data(supi, Some(&s_nssai), "ims"),
            Err(DbiError::SessionNotFound)
        ));
        assert!(matches!(
            nextgcore_dbi_session_data("imsi-999990000009999", Some(&s_nssai), "internet"),
            Err(DbiError::SubscriberNotFound(_))
        ));
        assert!(matches!(
            nextgcore_dbi_session_data("", Some(&s_nssai), "internet"),
            Err(DbiError::InvalidSupi(_))
        ));
    }
}
