//! NSSF Context Management
//!
//! Port of src/nssf/context.c - NSSF context with NSI list and Home list

use crate::availability::{self, Area, Entry};
use crate::home_nssf::{HomeAnswers, NsiInformation};
use crate::replacement::Replacement;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Instant;

/// S-NSSAI (Single Network Slice Selection Assistance Information)
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct SNssai {
    pub sst: u8,
    pub sd: Option<u32>,
}

impl SNssai {
    pub fn new(sst: u8, sd: Option<u32>) -> Self {
        Self { sst, sd }
    }

    /// Create S-NSSAI from SST and SD values
    pub fn from_sst_sd(sst: u8, sd: u32) -> Self {
        Self {
            sst,
            sd: sd_or_none(sd),
        }
    }
}

/// The reserved SD value meaning "no SD value associated with the SST"
/// (TS 23.003 §28.4.2: "defined as hexadecimal FFFFFF. In certain protocols, the
/// SD field is not included to indicate that no SD value is associated with the
/// SST").
pub const SD_NONE: u32 = 0xFF_FFFF;

/// An SD value as this NSSF stores it: the reserved `FFFFFF` is the same slice
/// as an absent SD, so both are `None`.
///
/// Every place an SD enters the NSSF -- wire JSON, YAML configuration, the
/// subscriber store -- goes through this, so the comparisons between them
/// (subscription, TA availability, NSI lookup, PLMN restriction) agree on which
/// spelling is which slice.
pub fn sd_or_none(sd: u32) -> Option<u32> {
    (sd != SD_NONE).then_some(sd)
}

/// Parse a 6-hex-digit SD, normalizing the reserved value (see [`sd_or_none`]).
/// `None` = the text is not hex at all.
pub fn sd_from_hex(hex: &str) -> Option<Option<u32>> {
    u32::from_str_radix(hex, 16).ok().map(sd_or_none)
}

/// PLMN ID
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct PlmnId {
    pub mcc: String,
    pub mnc: String,
}

impl PlmnId {
    pub fn new(mcc: &str, mnc: &str) -> Self {
        Self {
            mcc: mcc.to_string(),
            mnc: mnc.to_string(),
        }
    }

    /// Create from raw bytes (3 bytes)
    pub fn from_bytes(bytes: &[u8; 3]) -> Self {
        let mcc = format!(
            "{}{}{}",
            bytes[0] & 0x0F,
            (bytes[0] >> 4) & 0x0F,
            bytes[1] & 0x0F
        );
        let mnc2 = (bytes[1] >> 4) & 0x0F;
        let mnc = if mnc2 == 0x0F {
            format!("{}{}", bytes[2] & 0x0F, (bytes[2] >> 4) & 0x0F)
        } else {
            format!("{}{}{}", bytes[2] & 0x0F, (bytes[2] >> 4) & 0x0F, mnc2)
        };
        Self { mcc, mnc }
    }
}

/// 5GS TAI (Tracking Area Identity)
#[derive(Debug, Clone, Default)]
pub struct Tai {
    pub plmn_id: PlmnId,
    pub tac: u32,
}

/// Roaming indication
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RoamingIndication {
    #[default]
    NonRoaming,
    LocalBreakout,
    HomeRouted,
}

impl RoamingIndication {
    pub fn from_openapi(value: i32) -> Self {
        match value {
            1 => RoamingIndication::NonRoaming,
            2 => RoamingIndication::LocalBreakout,
            3 => RoamingIndication::HomeRouted,
            _ => RoamingIndication::NonRoaming,
        }
    }

    pub fn to_openapi(&self) -> i32 {
        match self {
            RoamingIndication::NonRoaming => 1,
            RoamingIndication::LocalBreakout => 2,
            RoamingIndication::HomeRouted => 3,
        }
    }
}

/// NSSF NSI (Network Slice Instance) context
/// Port of nssf_nsi_t from context.h
#[derive(Debug, Clone)]
pub struct NssfNsi {
    pub id: u64,
    pub nrf_id: String,
    pub nsi_id: String,
    pub s_nssai: SNssai,
    // #1500: no per-UE state here (TAI, roaming indication). An NSI is shared
    // by every UE that selects its S-NSSAI; request values belong to the
    // request.
}

impl NssfNsi {
    pub fn new(id: u64, nrf_id: &str, sst: u8, sd: Option<u32>) -> Self {
        Self {
            id,
            nrf_id: nrf_id.to_string(),
            // TS 29.531: nsiId is an opaque slice-instance identifier, not a
            // pool index. Use a UUID so identifiers are not guessable/sequential.
            nsi_id: uuid::Uuid::new_v4().to_string(),
            s_nssai: SNssai::new(sst, sd),
        }
    }
}

/// NSSAI Availability info stored per NF
///
/// `doc` is the canonical TS 29.531 `NssaiAvailabilityInfo` JSON document as
/// last PUT/PATCHed by the consumer (AMF); the entries and the flattened list
/// are derived from it for fast lookup.
#[derive(Debug, Clone)]
pub struct NssaiAvailabilityInfo {
    pub nf_id: String,
    pub supported_snssai_list: Vec<SNssai>,
    pub entries: Vec<Entry>,
    pub doc: serde_json::Value,
}

/// NSSAI availability change subscription (TS 29.531 NssfEventSubscriptionCreateData)
#[derive(Debug, Clone, Default)]
pub struct NssfSubscription {
    pub subscription_id: String,
    /// Callback URI for NssfEventNotification POSTs (mandatory)
    pub nf_nssai_availability_uri: String,
    /// The areas of `taiList` and `taiRangeList`; empty for all of them.
    pub area: Area,
    /// Whether the consumer has the ONSSAI feature (TS 29.531 §6.2.8): only then may the
    /// answers and notifications hold `taiList` and `taiRangeList`.
    pub onssai: bool,
    /// Subscribed event (mandatory), e.g. SNSSAI_STATUS_CHANGE_REPORT
    pub event: String,
    /// NSSF-assigned expiry, RFC 3339 UTC (TS 29.531 Table 6.2.6.2.9-1).
    ///
    /// **Assigned by the NSSF**, not merely echoed from the consumer: the NSSF
    /// owns the subscription's lifecycle, and a subscription whose lifetime the
    /// producer does not bound cannot be swept. A consumer-requested expiry is
    /// honoured only when it is EARLIER than the NSSF's own bound.
    pub expiry: Option<String>,
    /// The events this NSSF accepted for the subscription
    /// (`acceptedEvents`, TS 29.531 Table 6.2.6.2.9-1). Empty in a snapshot from
    /// before #2994: such a subscription is one to the status change.
    pub accepted_events: Vec<String>,
    /// `additionalEvents`, as the consumer wrote them.
    pub additional_events: Vec<String>,
    /// For a subscription to the Network Slice Replacement (#2994).
    pub replacement: Option<crate::replacement::Interest>,
    pub amf_id: Option<String>,
    pub amf_set_id: Option<String>,
    /// #1909: the verified NF Instance ID of the consumer that created the
    /// subscription (`nextgcore_sbi::owner_binding`), the only one that may
    /// modify or remove it. Persisted; a snapshot written before #1909 restores
    /// it `None`, which the production profile freezes until the NSSF-assigned
    /// expiry sweeps it.
    pub owner: Option<String>,
}

impl NssfSubscription {
    /// Serialize as NssfEventSubscriptionCreatedData-compatible JSON (without
    /// authorizedNssaiAvailabilityData, which the caller appends).
    pub fn to_created_json(&self) -> serde_json::Value {
        let mut v = serde_json::json!({ "subscriptionId": self.subscription_id });
        if let Some(ref e) = self.expiry {
            v["expiry"] = serde_json::json!(e);
        }
        if !self.accepted_events.is_empty() {
            v["acceptedEvents"] = serde_json::json!(self.accepted_events);
        }
        // TS 29.531 §6.2.8: ONSSAI is bit 1, NSRP bit 7. The features that both sides have.
        let features = u8::from(self.onssai) | (u8::from(self.replacement.is_some()) << 6);
        if features != 0 {
            v["supportedFeatures"] = serde_json::json!(format!("{features:x}"));
        }
        v
    }

    /// Whether the consumer hears of changes of the NSSAI availability.
    pub fn reports_status_changes(&self) -> bool {
        self.accepted_events.is_empty()
            || self
                .accepted_events
                .iter()
                .any(|e| e == "SNSSAI_STATUS_CHANGE_REPORT")
    }

    /// Whether this subscription's expiry has passed.
    ///
    /// An expiry that cannot be parsed is treated as NOT expired: refusing to
    /// serve a subscription because the NSSF cannot read its own timestamp would
    /// turn a formatting bug into silent notification loss. The value the NSSF
    /// assigns is always parseable; only a hand-edited snapshot could be not.
    pub fn is_expired_at(&self, now_secs: u64) -> bool {
        match self.expiry.as_deref() {
            Some(text) => match nextgcore_sbi::datetime::rfc3339_to_epoch(text) {
                Some(deadline) => now_secs >= deadline,
                None => {
                    log::warn!(
                        "subscription {} has an unparseable expiry {text:?}; treating it as \
                         live rather than dropping notifications",
                        self.subscription_id
                    );
                    false
                }
            },
            // No expiry at all: unbounded. The create path always assigns one, so
            // this is only reachable for a record restored from an older snapshot.
            None => false,
        }
    }

    /// Serialize the full subscription for the on-disk snapshot (lossless),
    /// using the canonical TS 29.571 Tai JSON encoding for the TAI list.
    fn to_persist_json(&self) -> serde_json::Value {
        let mut v = serde_json::json!({
            "subscriptionId": self.subscription_id,
            "nfNssaiAvailabilityUri": self.nf_nssai_availability_uri,
            "event": self.event,
            "onssai": self.onssai,
        });
        self.area.put_into(&mut v);
        let obj = v.as_object_mut().expect("object");
        if let Some(ref e) = self.expiry {
            obj.insert("expiry".into(), serde_json::json!(e));
        }
        if let Some(ref a) = self.amf_id {
            obj.insert("amfId".into(), serde_json::json!(a));
        }
        if let Some(ref a) = self.amf_set_id {
            obj.insert("amfSetId".into(), serde_json::json!(a));
        }
        if let Some(ref o) = self.owner {
            obj.insert("owner".into(), serde_json::json!(o));
        }
        obj.insert(
            "acceptedEvents".into(),
            serde_json::json!(self.accepted_events),
        );
        obj.insert(
            "additionalEvents".into(),
            serde_json::json!(self.additional_events),
        );
        if let Some(interest) = &self.replacement {
            obj.insert("nsrpSubscribeInfo".into(), interest.to_json());
            obj.insert("toldReplacements".into(), interest.told_to_persist().into());
        }
        v
    }

    /// Reconstruct a subscription from its persisted JSON form.
    fn from_persist_json(v: &serde_json::Value) -> Option<NssfSubscription> {
        let subscription_id = v.get("subscriptionId")?.as_str()?.to_string();
        let nf_nssai_availability_uri = v.get("nfNssaiAvailabilityUri")?.as_str()?.to_string();
        let event = v.get("event")?.as_str()?.to_string();
        let str_at = |k: &str| v.get(k).and_then(|x| x.as_str()).map(|s| s.to_string());
        let strings_at = |k: &str| {
            let strings = v.get(k).and_then(|x| x.as_array()).into_iter().flatten();
            strings.filter_map(|s| Some(s.as_str()?.to_string()))
        };
        let replacement = v.get("nsrpSubscribeInfo").and_then(|info| {
            let mut interest = crate::replacement::Interest::from_json(info).ok()?;
            interest.restore_told(&v["toldReplacements"]);
            Some(interest)
        });
        Some(NssfSubscription {
            subscription_id,
            nf_nssai_availability_uri,
            area: Area::from_json(v).0,
            onssai: v.get("onssai").and_then(|x| x.as_bool()).unwrap_or(false),
            event,
            expiry: str_at("expiry"),
            accepted_events: strings_at("acceptedEvents").collect(),
            additional_events: strings_at("additionalEvents").collect(),
            replacement,
            amf_id: str_at("amfId"),
            amf_set_id: str_at("amfSetId"),
            owner: str_at("owner"),
        })
    }
}

/// Parse an S-NSSAI from TS 29.571 Snssai JSON (`{"sst": 1, "sd": "010203"}`)
pub fn snssai_from_json(v: &serde_json::Value) -> Option<SNssai> {
    let sst = v.get("sst")?.as_u64()?;
    if sst > 255 {
        return None;
    }
    let sd = match v.get("sd") {
        Some(serde_json::Value::String(s)) => sd_from_hex(s)?,
        Some(serde_json::Value::Null) | None => None,
        _ => return None,
    };
    Some(SNssai::new(sst as u8, sd))
}

/// Serialize an S-NSSAI as TS 29.571 Snssai JSON
pub fn snssai_to_json(s: &SNssai) -> serde_json::Value {
    let mut v = serde_json::json!({ "sst": s.sst });
    if let Some(sd) = s.sd {
        v["sd"] = serde_json::json!(format!("{sd:06x}"));
    }
    v
}

/// Parse a TAI from TS 29.571 Tai JSON
pub fn tai_from_json(v: &serde_json::Value) -> Option<Tai> {
    let plmn = v.get("plmnId")?;
    let mcc = plmn.get("mcc")?.as_str()?;
    let mnc = plmn.get("mnc")?.as_str()?;
    let tac = u32::from_str_radix(v.get("tac")?.as_str()?, 16).ok()?;
    Some(Tai {
        plmn_id: PlmnId::new(mcc, mnc),
        tac,
    })
}

/// Serialize a TAI as TS 29.571 Tai JSON
pub fn tai_to_json(t: &Tai) -> serde_json::Value {
    serde_json::json!({
        "plmnId": { "mcc": t.plmn_id.mcc, "mnc": t.plmn_id.mnc },
        "tac": format!("{:06x}", t.tac),
    })
}

/// Build a derived NssaiAvailabilityInfo from a stored doc.
pub fn availability_info_from_doc(nf_id: &str, doc: serde_json::Value) -> NssaiAvailabilityInfo {
    let entries = availability::entries(&doc);
    let mut supported = Vec::new();
    for s in entries.iter().flat_map(|e| &e.snssais) {
        if !supported.contains(s) {
            supported.push(s.clone());
        }
    }
    NssaiAvailabilityInfo {
        nf_id: nf_id.to_string(),
        supported_snssai_list: supported,
        entries,
        doc,
    }
}

/// NSSF Context - main context structure for NSSF
/// Port of nssf_context_t from context.h
pub struct NssfContext {
    /// NSI list (by pool ID)
    nsi_list: RwLock<HashMap<u64, NssfNsi>>,
    /// Where the NSSFs of home PLMNs are (`nssf.home_nssf`)
    home_nssfs: RwLock<Vec<(PlmnId, (String, u16))>>,
    /// What they answered
    home_answers: RwLock<HomeAnswers>,
    /// S-NSSAI -> NSI ID hash for quick lookup
    snssai_hash: RwLock<HashMap<(u8, Option<u32>), u64>>,
    /// NSSAI availability per NF instance ID (B24.4)
    pub(crate) nssai_availability: RwLock<HashMap<String, NssaiAvailabilityInfo>>,
    /// Availability-change subscriptions by subscriptionId (TS 29.531 §5.2.2.5)
    subscriptions: RwLock<HashMap<String, NssfSubscription>>,
    /// Configured target AMF Set ID for AMF re-selection (TS 29.531 targetAmfSet)
    target_amf_set: RwLock<Option<String>>,
    /// Explicitly configured set of S-NSSAIs supported in this PLMN
    /// (TS 29.531 §6.2.3.2.3.1). `None` => NO restriction configured =>
    /// allow-all (matched-sim back-compat); `Some(set)` => only these
    /// S-NSSAIs may be reported in an NSSAIAvailability PUT/PATCH.
    plmn_supported_snssai_restriction: RwLock<Option<Vec<SNssai>>>,
    /// Per-home-PLMN S-NSSAI restrictions included in
    /// `AuthorizedNssaiAvailabilityData.restrictedSnssaiList` responses
    /// (TS 29.531 §5.3.2.2 / §6.2.6.2.4 RestrictedSnssai). Key:
    /// (home_mcc, home_mnc). Value: S-NSSAIs restricted for subscribers of
    /// that home PLMN. Default empty = no restrictions (matched-sim
    /// back-compat; `restrictedSnssaiList` is absent when this map is empty).
    per_plmn_snssai_restrictions: RwLock<HashMap<(String, String), Vec<SNssai>>>,
    /// The S-NSSAIs that are replaced (#2994). `None`: there is no
    /// `nssf.snssai_replacement_file`, so this NSSF does not report the event.
    replacements: RwLock<Option<Vec<Replacement>>>,
    /// Next NSI ID
    next_nsi_id: AtomicUsize,
    /// Maximum number of NF instances (pool size)
    max_num_of_nf: usize,
    /// Context initialized flag
    initialized: AtomicBool,
    /// Optional on-disk snapshot path for NSSAI-availability subscriptions and
    /// availability data. `None` => purely in-memory (previous behaviour).
    state_path: Option<PathBuf>,
    /// Issue #66: set when `load` could not read the snapshot. While set,
    /// `persist` REFUSES to write, so an unreadable file is never replaced by the
    /// empty state that failing to read it produced. `AtomicBool` because
    /// `persist` takes `&self`.
    state_unreadable: std::sync::atomic::AtomicBool,
}

impl NssfContext {
    pub fn new() -> Self {
        Self {
            nsi_list: RwLock::new(HashMap::new()),
            home_nssfs: RwLock::default(),
            home_answers: RwLock::default(),
            snssai_hash: RwLock::new(HashMap::new()),
            nssai_availability: RwLock::new(HashMap::new()),
            subscriptions: RwLock::new(HashMap::new()),
            target_amf_set: RwLock::new(None),
            plmn_supported_snssai_restriction: RwLock::new(None),
            per_plmn_snssai_restrictions: RwLock::new(HashMap::new()),
            replacements: RwLock::default(),
            next_nsi_id: AtomicUsize::new(1),
            max_num_of_nf: 0,
            initialized: AtomicBool::new(false),
            state_path: None,
            state_unreadable: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Create a context that snapshots availability subscriptions / data to
    /// `path`, restoring any prior state on construction.
    pub fn with_state_path(path: impl Into<PathBuf>) -> Self {
        let mut ctx = Self::new();
        ctx.state_path = Some(path.into());
        ctx.load();
        ctx
    }

    // -- persistence (NSSAI-availability subscriptions + availability data) --

    /// Serialize availability subscriptions and per-NF availability docs to a
    /// single snapshot document.
    fn snapshot(&self) -> serde_json::Value {
        let subscriptions: Vec<serde_json::Value> = self
            .subscriptions
            .read()
            .map(|s| s.values().map(|sub| sub.to_persist_json()).collect())
            .unwrap_or_default();
        // Availability is fully reconstructible from (nfId, canonical doc).
        let availability: Vec<serde_json::Value> = self
            .nssai_availability
            .read()
            .map(|m| {
                m.values()
                    .map(|i| serde_json::json!({ "nfId": i.nf_id, "doc": i.doc }))
                    .collect()
            })
            .unwrap_or_default();
        serde_json::json!({
            "version": 1,
            "subscriptions": subscriptions,
            "availability": availability,
        })
    }

    /// Persist the current context. No-op without a configured path.
    fn persist(&self) {
        let Some(path) = self.state_path.as_ref() else {
            return;
        };
        // Issue #66: a failed load left this context EMPTY, so writing now would
        // replace the unreadable file with nothing and make the loss permanent --
        // here, every slice-availability subscription and per-NF availability document. Refuse, and keep saying so.
        if self
            .state_unreadable
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            log::error!(
                "NSSF refusing to persist to {}: its previous contents could not be read, \
                 and overwriting them with the current (empty) state would make the loss \
                 permanent. Move the file aside to start fresh.",
                path.display()
            );
            return;
        }
        // #2151: snapshot under the path's write lock, so concurrent persists
        // publish in snapshot order.
        if let Err(e) = nextgcore_core::state_store::write_snapshot_with(path, || self.snapshot()) {
            log::warn!("NSSF state persist failed: {e}");
        }
    }

    /// Load state from the configured path (no-op when unset/not-yet-created).
    fn load(&mut self) {
        let Some(path) = self.state_path.clone() else {
            return;
        };
        match nextgcore_core::state_store::read_snapshot(&path) {
            Ok(Some(doc)) => self.restore_from(&doc),
            // No file yet: a first boot, not a problem.
            Ok(None) => {}
            // Issue #66: unreadable or malformed. This USED to be a `warn!` and a
            // silent empty start, after which the first mutation rewrote the file
            // from that empty state and made the loss permanent. Now the context
            // is marked unreadable so `persist` refuses and the file survives.
            Err(e) => {
                log::error!(
                    "NSSF state load failed, starting EMPTY and refusing to overwrite the \
                     file: {e}"
                );
                self.state_unreadable
                    .store(true, std::sync::atomic::Ordering::Relaxed);
            }
        }
    }

    /// Restore subscriptions and availability data from a snapshot document.
    fn restore_from(&self, doc: &serde_json::Value) {
        if let Some(arr) = doc.get("subscriptions").and_then(|v| v.as_array()) {
            if let Ok(mut subs) = self.subscriptions.write() {
                for sd in arr {
                    if let Some(sub) = NssfSubscription::from_persist_json(sd) {
                        subs.insert(sub.subscription_id.clone(), sub);
                    }
                }
            }
        }
        if let Some(arr) = doc.get("availability").and_then(|v| v.as_array()) {
            if let Ok(mut avail) = self.nssai_availability.write() {
                for ad in arr {
                    let (Some(nf_id), Some(av_doc)) =
                        (ad.get("nfId").and_then(|v| v.as_str()), ad.get("doc"))
                    else {
                        continue;
                    };
                    let info = availability_info_from_doc(nf_id, av_doc.clone());
                    avail.insert(nf_id.to_string(), info);
                }
            }
        }
    }

    pub fn init(&mut self, max_nf: usize) {
        if self.initialized.load(Ordering::SeqCst) {
            return;
        }
        self.max_num_of_nf = max_nf;
        self.initialized.store(true, Ordering::SeqCst);
        log::info!("NSSF context initialized with max {max_nf} NF instances");
    }

    pub fn fini(&mut self) {
        if !self.initialized.load(Ordering::SeqCst) {
            return;
        }
        self.nsi_remove_all();
        self.initialized.store(false, Ordering::SeqCst);
        log::info!("NSSF context finalized");
    }

    pub fn is_initialized(&self) -> bool {
        self.initialized.load(Ordering::SeqCst)
    }

    // NSI management

    pub fn nsi_add(&self, nrf_id: &str, sst: u8, sd: Option<u32>) -> Option<NssfNsi> {
        let mut nsi_list = self.nsi_list.write().ok()?;
        let mut snssai_hash = self.snssai_hash.write().ok()?;

        if nsi_list.len() >= self.max_num_of_nf {
            log::error!("Maximum number of NSIs [{}] reached", self.max_num_of_nf);
            return None;
        }

        let id = self.next_nsi_id.fetch_add(1, Ordering::SeqCst) as u64;
        let nsi = NssfNsi::new(id, nrf_id, sst, sd);

        snssai_hash.insert((sst, sd), id);
        nsi_list.insert(id, nsi.clone());

        log::debug!("NSSF NSI added (id={id}, sst={sst}, sd={sd:?})");
        Some(nsi)
    }

    pub fn nsi_remove(&self, id: u64) -> Option<NssfNsi> {
        let mut nsi_list = self.nsi_list.write().ok()?;
        let mut snssai_hash = self.snssai_hash.write().ok()?;

        if let Some(nsi) = nsi_list.remove(&id) {
            snssai_hash.remove(&(nsi.s_nssai.sst, nsi.s_nssai.sd));
            log::debug!("NSSF NSI removed (id={id})");
            return Some(nsi);
        }
        None
    }

    pub fn nsi_remove_all(&self) {
        if let (Ok(mut nsi_list), Ok(mut snssai_hash)) =
            (self.nsi_list.write(), self.snssai_hash.write())
        {
            nsi_list.clear();
            snssai_hash.clear();
        }
    }

    pub fn nsi_find_by_s_nssai(&self, s_nssai: &SNssai) -> Option<NssfNsi> {
        // Lock order nsi_list < snssai_hash (matches nsi_add/nsi_remove); taking
        // snssai_hash first would be an AB-BA deadlock vs nsi_add.
        let nsi_list = self.nsi_list.read().ok()?;
        let snssai_hash = self.snssai_hash.read().ok()?;
        snssai_hash
            .get(&(s_nssai.sst, s_nssai.sd))
            .and_then(|&id| nsi_list.get(&id).cloned())
    }

    pub fn nsi_find_by_id(&self, id: u64) -> Option<NssfNsi> {
        let nsi_list = self.nsi_list.read().ok()?;
        nsi_list.get(&id).cloned()
    }

    pub fn nsi_update(&self, nsi: &NssfNsi) -> bool {
        if let Ok(mut nsi_list) = self.nsi_list.write() {
            if let Some(existing) = nsi_list.get_mut(&nsi.id) {
                *existing = nsi.clone();
                return true;
            }
        }
        false
    }

    // The home NSSFs and their answers

    /// Configure where the NSSFs of home PLMNs are: `nssf.home_nssf`, in its order.
    pub fn set_home_nssfs(&self, list: Vec<(PlmnId, (String, u16))>) {
        if let Ok(mut nssfs) = self.home_nssfs.write() {
            *nssfs = list;
        }
    }

    pub fn home_nssf_addresses(&self, plmn: &PlmnId) -> Vec<(String, u16)> {
        let of_plmn = |list: &Vec<(PlmnId, (String, u16))>| {
            let own = list.iter().filter(|(p, _)| p == plmn);
            own.map(|(_, address)| address.clone()).collect()
        };
        self.home_nssfs
            .read()
            .map(|l| of_plmn(&l))
            .unwrap_or_default()
    }

    /// The answer of the home NSSF for this S-NSSAI, if there is a recent one.
    pub fn home_answer(&self, plmn: &PlmnId, snssai: &SNssai) -> Option<NsiInformation> {
        let answers = self.home_answers.read().ok()?;
        answers.get(plmn, snssai, Instant::now())
    }

    pub fn keep_home_answer(&self, plmn: &PlmnId, snssai: &SNssai, info: NsiInformation) {
        if let Ok(mut answers) = self.home_answers.write() {
            answers.put(plmn, snssai, info, Instant::now(), self.max_num_of_nf);
        }
    }

    // NSSAI Availability management (B24.4)

    /// Stores the document of `nf_id` and returns the one it replaces.
    pub fn set_nssai_availability(
        &self,
        nf_id: &str,
        info: NssaiAvailabilityInfo,
    ) -> Option<NssaiAvailabilityInfo> {
        let old = self
            .nssai_availability
            .write()
            .ok()
            .and_then(|mut avail| avail.insert(nf_id.to_string(), info));
        self.persist();
        old
    }

    pub fn get_nssai_availability(&self, nf_id: &str) -> Option<NssaiAvailabilityInfo> {
        let avail = self.nssai_availability.read().ok()?;
        avail.get(nf_id).cloned()
    }

    /// Removes the document of `nf_id` and returns it.
    pub fn remove_nssai_availability(&self, nf_id: &str) -> Option<NssaiAvailabilityInfo> {
        let removed = self
            .nssai_availability
            .write()
            .ok()
            .and_then(|mut avail| avail.remove(nf_id));
        if removed.is_some() {
            self.persist();
        }
        removed
    }

    /// Snapshot all stored availability docs (nfId, doc)
    pub fn all_nssai_availability(&self) -> Vec<NssaiAvailabilityInfo> {
        self.nssai_availability
            .read()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default()
    }

    /// True if any availability data has been provided by any NF
    pub fn has_availability_data(&self) -> bool {
        self.nssai_availability
            .read()
            .map(|m| !m.is_empty())
            .unwrap_or(false)
    }

    /// Per-AMF supported S-NSSAIs snapshot: (nfId, supported list)
    pub fn per_nf_supported_snssais(&self) -> Vec<(String, Vec<SNssai>)> {
        self.nssai_availability
            .read()
            .map(|m| {
                m.values()
                    .map(|i| (i.nf_id.clone(), i.supported_snssai_list.clone()))
                    .collect()
            })
            .unwrap_or_default()
    }

    // Availability-change subscription management (TS 29.531 §5.2.2.5)

    pub fn subscription_add(&self, sub: NssfSubscription) {
        {
            if let Ok(mut subs) = self.subscriptions.write() {
                subs.insert(sub.subscription_id.clone(), sub);
            }
        }
        self.persist();
    }

    pub fn subscription_get(&self, id: &str) -> Option<NssfSubscription> {
        self.subscriptions.read().ok()?.get(id).cloned()
    }

    pub fn subscription_remove(&self, id: &str) -> bool {
        let removed = self
            .subscriptions
            .write()
            .map(|mut subs| subs.remove(id).is_some())
            .unwrap_or(false);
        if removed {
            self.persist();
        }
        removed
    }

    pub fn subscription_update(&self, sub: NssfSubscription) -> bool {
        let updated = {
            if let Ok(mut subs) = self.subscriptions.write() {
                if subs.contains_key(&sub.subscription_id) {
                    subs.insert(sub.subscription_id.clone(), sub);
                    true
                } else {
                    false
                }
            } else {
                false
            }
        };
        if updated {
            self.persist();
        }
        updated
    }

    pub fn replacements(&self) -> Option<Vec<Replacement>> {
        let replacements = self.replacements.read();
        replacements.unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn set_replacements(&self, replacements: Option<Vec<Replacement>>) {
        *self.replacements.write().unwrap_or_else(|e| e.into_inner()) = replacements;
    }

    /// The live subscriptions to the Network Slice Replacement.
    pub fn replacement_subscriptions(&self, now_secs: u64) -> Vec<NssfSubscription> {
        let subs = self.subscriptions.read().unwrap_or_else(|e| e.into_inner());
        subs.values()
            .filter(|s| s.replacement.is_some() && !s.is_expired_at(now_secs))
            .cloned()
            .collect()
    }

    /// The consumer of the subscription `id` knows `told` now.
    pub fn replacement_told(&self, id: &str, told: Vec<Replacement>) {
        {
            let subs = self.subscriptions.write();
            let mut subs = subs.unwrap_or_else(|e| e.into_inner());
            let Some(interest) = subs.get_mut(id).and_then(|s| s.replacement.as_mut()) else {
                return;
            };
            interest.was_told(told);
        }
        self.persist();
    }

    /// NFs with an NSSAI availability document stored (#1334, `/metrics`).
    pub fn nssai_availability_count(&self) -> usize {
        self.nssai_availability.read().map(|m| m.len()).unwrap_or(0)
    }

    pub fn subscription_count(&self) -> usize {
        self.subscriptions.read().map(|s| s.len()).unwrap_or(0)
    }

    /// Subscriptions whose area overlaps `changed`
    /// (a subscription that names no area matches everything).
    pub fn subscriptions_matching(&self, changed: &Area) -> Vec<NssfSubscription> {
        // #94: an EXPIRED subscription never matches. Before this the filter
        // looked only at `tai_list`, so a subscription kept receiving
        // notifications for as long as the process lived, however long ago its
        // expiry had passed — the consumer had been told the subscription was
        // valid until an instant the NSSF then ignored.
        let now = nextgcore_sbi::datetime::now_epoch_secs();
        self.subscriptions
            .read()
            .map(|subs| {
                subs.values()
                    .filter(|s| !s.is_expired_at(now) && s.reports_status_changes())
                    .filter(|s| s.area.is_empty() || s.area.overlaps(changed))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Remove every subscription whose expiry has passed, returning their ids.
    ///
    /// Separate from [`Self::subscriptions_matching`]'s filter on purpose: the
    /// filter makes an expired subscription stop being SERVED immediately, and
    /// this sweep makes it stop being STORED. Relying on the sweep alone would
    /// leave a window in which an expired subscription is still notified;
    /// relying on the filter alone would accumulate records forever.
    pub fn sweep_expired_subscriptions(&self, now_secs: u64) -> Vec<String> {
        let expired: Vec<String> = match self.subscriptions.read() {
            Ok(subs) => subs
                .values()
                .filter(|s| s.is_expired_at(now_secs))
                .map(|s| s.subscription_id.clone())
                .collect(),
            Err(_) => return Vec::new(),
        };
        if expired.is_empty() {
            return expired;
        }
        if let Ok(mut subs) = self.subscriptions.write() {
            for id in &expired {
                subs.remove(id);
            }
        }
        log::info!(
            "swept {} expired NSSAI-availability subscription(s): {expired:?}",
            expired.len()
        );
        // Guards dropped before persisting: persist -> snapshot re-reads these
        // maps and std RwLock is not reentrant.
        self.persist();
        expired
    }

    // Target AMF set configuration

    pub fn set_target_amf_set(&self, set_id: &str) {
        if let Ok(mut t) = self.target_amf_set.write() {
            *t = Some(set_id.to_string());
        }
    }

    /// Clear the configured target AMF set (reverts to `None`).
    pub fn clear_target_amf_set(&self) {
        if let Ok(mut t) = self.target_amf_set.write() {
            *t = None;
        }
    }

    pub fn get_target_amf_set(&self) -> Option<String> {
        self.target_amf_set.read().ok()?.clone()
    }

    // -- NSSAI-availability authorization & PLMN S-NSSAI support (nssfd-01) --

    /// Configure (or clear) the set of S-NSSAIs supported in this PLMN.
    ///
    /// `Some(list)` installs an explicit restriction; `None` clears it,
    /// restoring the default allow-all behaviour (matched-sim back-compat).
    pub fn set_plmn_supported_snssais(&self, list: Option<Vec<SNssai>>) {
        if let Ok(mut g) = self.plmn_supported_snssai_restriction.write() {
            *g = list;
        }
    }

    /// The PLMN-supported S-NSSAI set sourced from NSSF configuration
    /// (TS 29.531 §6.2.3.2.3.1). Returns an empty vector when NO restriction
    /// is configured; callers MUST consult [`Self::has_plmn_snssai_restriction`]
    /// to distinguish "no restriction (allow all)" from "restricted to {}".
    pub fn plmn_supported_snssais(&self) -> Vec<SNssai> {
        self.plmn_supported_snssai_restriction
            .read()
            .ok()
            .and_then(|g| g.clone())
            .unwrap_or_default()
    }

    /// Whether an explicit PLMN-supported-S-NSSAI restriction is configured.
    ///
    /// Default-allow stance (TS 29.531 §6.2.3.2.3.1 + matched-sim back-compat):
    /// when this is `false` the NSSF accepts ANY reported S-NSSAI; only an
    /// explicitly configured restriction can trigger 403 SNSSAI_NOT_SUPPORTED.
    pub fn has_plmn_snssai_restriction(&self) -> bool {
        self.plmn_supported_snssai_restriction
            .read()
            .map(|g| g.is_some())
            .unwrap_or(false)
    }

    /// Whether the NF service consumer identified by `nf_id` is authorized to
    /// update the NSSAI-availability information for `_tai` (TS 33.521).
    ///
    /// Default-allow stance (matched-sim back-compat): authorize any non-empty
    /// NF Id and reject only a missing/empty NF Id, rather than requiring an
    /// NRF round-trip that would break the matched simulator's AMF. `_tai` is
    /// accepted for spec fidelity and future per-TA authorization (TS 33.521)
    /// but is not consulted under the default-allow policy.
    /// Whether `caller` may write the NSSAI-availability document owned by
    /// `nf_id` (TS 29.531 Table 6.2.3.2.3.1-2, TS 33.501 §13.4.1).
    ///
    /// The resource is one AMF's slice picture, so the only consumer entitled to
    /// write it is that AMF. `caller` is an identity THIS PROCESS attested — a
    /// verified OAuth2 token `sub` or a verified client-certificate URI SAN —
    /// never a value taken from the request body or path.
    ///
    /// Before #94 this was `!nf_id.trim().is_empty()`: it checked only that the
    /// path segment was non-empty, so any reachable NF could overwrite any AMF's
    /// availability document, and the `tai` argument was accepted and ignored.
    ///
    /// `caller: None` means no attestable identity was presented. That is a
    /// DENIAL here; the decision about whether an unauthenticated deployment may
    /// opt out lives with the caller of this function, where the operator's
    /// explicit choice is visible.
    pub fn nf_authorized_for_availability(
        &self,
        nf_id: &str,
        caller: Option<&str>,
        _tai: &Tai,
    ) -> bool {
        if nf_id.trim().is_empty() {
            return false;
        }
        match caller {
            // TS 29.510 nfInstanceId is a UUID, compared case-insensitively
            // because the hex may be presented in either case.
            Some(id) => id.trim().eq_ignore_ascii_case(nf_id.trim()),
            None => false,
        }
    }

    // -- nssfd-02: per-home-PLMN S-NSSAI restrictions (restrictedSnssaiList) --

    /// Configure S-NSSAI restrictions for a specific home PLMN
    /// (TS 29.531 §5.3.2.2 / §6.2.6.2.4 `restrictedSnssaiList`).
    ///
    /// When configured, `authorized_availability_response` includes these in
    /// the `restrictedSnssaiList` of the `AuthorizedNssaiAvailabilityData`
    /// response. Default: empty map (no restrictions).
    pub fn set_plmn_snssai_restrictions(&self, home_plmn: &PlmnId, restricted: Vec<SNssai>) {
        if let Ok(mut m) = self.per_plmn_snssai_restrictions.write() {
            m.insert((home_plmn.mcc.clone(), home_plmn.mnc.clone()), restricted);
        }
    }

    /// Clear all per-PLMN S-NSSAI restrictions (restores matched-sim
    /// back-compat / default-allow state).
    pub fn clear_plmn_snssai_restrictions(&self) {
        if let Ok(mut m) = self.per_plmn_snssai_restrictions.write() {
            m.clear();
        }
    }

    /// The S-NSSAI restrictions of every home PLMN (TS 29.531 §6.2.6.2.5). They are
    /// configured for the whole serving PLMN, so they hold in each tracking area.
    pub fn plmn_snssai_restrictions(&self) -> Vec<(PlmnId, Vec<SNssai>)> {
        let mut all: Vec<(PlmnId, Vec<SNssai>)> = self
            .per_plmn_snssai_restrictions
            .read()
            .map(|m| {
                m.iter()
                    .map(|((mcc, mnc), snssais)| (PlmnId::new(mcc, mnc), snssais.clone()))
                    .collect()
            })
            .unwrap_or_default();
        all.sort_by(|(a, _), (b, _)| (&a.mcc, &a.mnc).cmp(&(&b.mcc, &b.mnc)));
        all
    }

    /// The S-NSSAIs of the serving PLMN that are closed for UEs of `home`
    /// (TS 23.501 §5.15.8).
    pub fn restricted_snssais_for_home(&self, home: &PlmnId) -> Vec<SNssai> {
        self.per_plmn_snssai_restrictions
            .read()
            .ok()
            .and_then(|m| m.get(&(home.mcc.clone(), home.mnc.clone())).cloned())
            .unwrap_or_default()
    }

    /// Get supported S-NSSAIs for a specific TAI from NSSAI availability data.
    ///
    /// Walks the per-TA `supportedNssaiAvailabilityData` entries of each
    /// stored doc so the TAI -> S-NSSAI association is preserved (an AMF may
    /// support different slices in different TAs).
    pub fn get_supported_snssai_for_tai(&self, tai: &Tai) -> Vec<SNssai> {
        let mut result: Vec<SNssai> = Vec::new();
        if let Ok(avail) = self.nssai_availability.read() {
            for info in avail.values() {
                for entry in info.entries.iter().filter(|e| e.area.contains(tai)) {
                    for snssai in &entry.snssais {
                        if !result.contains(snssai) {
                            result.push(snssai.clone());
                        }
                    }
                }
            }
        }
        result
    }

    /// Get all NSI entries
    pub fn nsi_get_all(&self) -> Vec<NssfNsi> {
        self.nsi_list
            .read()
            .map(|l| l.values().cloned().collect())
            .expect("value expected")
    }

    /// Get NSI load percentage
    pub fn get_nsi_load(&self) -> i32 {
        let nsi_count = self.nsi_list.read().map(|l| l.len()).unwrap_or(0);
        if self.max_num_of_nf == 0 {
            return 0;
        }
        ((nsi_count * 100) / self.max_num_of_nf) as i32
    }

    pub fn nsi_count(&self) -> usize {
        self.nsi_list.read().map(|l| l.len()).unwrap_or(0)
    }

    #[cfg(test)]
    pub fn home_count(&self) -> usize {
        self.home_answers.read().map(|l| l.len()).unwrap_or(0)
    }
}

impl Default for NssfContext {
    fn default() -> Self {
        Self::new()
    }
}

/// Global NSSF context (thread-safe singleton)
static GLOBAL_NSSF_CONTEXT: std::sync::OnceLock<Arc<RwLock<NssfContext>>> =
    std::sync::OnceLock::new();

/// Get the global NSSF context
pub fn nssf_self() -> Arc<RwLock<NssfContext>> {
    GLOBAL_NSSF_CONTEXT
        .get_or_init(|| Arc::new(RwLock::new(NssfContext::new())))
        .clone()
}

/// Initialise the global NSSF context with an on-disk snapshot path for
/// NSSAI-availability subscriptions and availability data, restoring any
/// previously persisted state. Must be called before the first [`nssf_self`]
/// use to take effect; returns `false` if the context was already initialised.
///
/// Passing `None` leaves the context purely in-memory (the default).
pub fn nssf_context_init_with_state(state_path: Option<PathBuf>) -> bool {
    let ctx = match state_path {
        Some(p) => NssfContext::with_state_path(p),
        None => NssfContext::new(),
    };
    GLOBAL_NSSF_CONTEXT.set(Arc::new(RwLock::new(ctx))).is_ok()
}

/// Initialize the global NSSF context
///
/// LATCHES: [`NssfContext::init`] returns early once `initialized` is set, and
/// it clears nothing even on the first call — it only records `max_num_of_nf`.
/// So calling this a second time is a no-op, and it can never be used to give a
/// caller a fresh context. Production wants exactly that (the restore at
/// [`nssf_context_init_with_state`] runs first and must survive this call);
/// tests that need isolation must use `nssf_test_guard`.
pub fn nssf_context_init(max_nf: usize) {
    let ctx = nssf_self();
    if let Ok(mut context) = ctx.write() {
        context.init(max_nf);
    };
}

/// The ONE lock over the process-global NSSF context.
///
/// Declared here, beside the global it guards, so every module's tests take the
/// same one. #346: nssfd had three guards over this single global — a
/// `NSSF_TEST_LOCK` private to `main`'s test module, an `availability_state_guard`
/// tokio mutex next to it, and nothing at all in `nnssf_handler`, whose
/// `setup_context` mutated the global from seven tests. Guards that do not order
/// against each other do not serialise anything: a test holding one ran
/// concurrently with a test holding the other, which is how CI saw
/// `test_nsselection_ue_cu_no_requested_nssai_no_allowed_list` lose its
/// `configuredNssai` to a sibling's availability document.
///
/// Poison-tolerant at every acquisition site, so one failing test does not turn
/// its siblings into misleading second failures.
#[cfg(test)]
pub(crate) static NSSF_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Serialise on [`NSSF_TEST_LOCK`] and hand the caller a context it fully owns.
///
/// Returns the guard, so the caller holds it for the rest of the test:
/// `let _guard = context::nssf_test_guard(512);`.
///
/// A lock alone was never enough here. It orders access; it does not reset
/// state, and `nssf_context_init` resets nothing either, so before #346 no
/// nssfd test started from a known context — whichever test ran first decided
/// what every later one read. This replaces the global's contents outright
/// rather than clearing field by field, so a field added later cannot be
/// forgotten here.
#[cfg(test)]
pub(crate) fn nssf_test_guard(max_nf: usize) -> std::sync::MutexGuard<'static, ()> {
    let guard = NSSF_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let ctx = nssf_self();
    if let Ok(mut context) = ctx.write() {
        // `NssfContext::new()` and not `mem::take`/`fini`: `fini` clears only the
        // NSI and home tables, leaving availability, subscriptions, the target
        // AMF set and the PLMN restriction behind — the four that actually leaked.
        *context = NssfContext::new();
        context.init(max_nf);
    }
    guard
}

/// Finalize the global NSSF context
pub fn nssf_context_final() {
    let ctx = nssf_self();
    if let Ok(mut context) = ctx.write() {
        context.fini();
    };
}

/// Get NSI load (for NF instance load reporting)
pub fn get_nsi_load() -> i32 {
    let ctx = nssf_self();
    if let Ok(context) = ctx.read() {
        return context.get_nsi_load();
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_nssf_context_new() {
        let ctx = NssfContext::new();
        assert!(!ctx.is_initialized());
        assert_eq!(ctx.nsi_count(), 0);
        assert_eq!(ctx.home_count(), 0);
    }

    #[test]
    fn test_nssf_context_init_fini() {
        let mut ctx = NssfContext::new();
        ctx.init(100);
        assert!(ctx.is_initialized());
        ctx.fini();
        assert!(!ctx.is_initialized());
    }

    #[test]
    fn test_nsi_add_remove() {
        let mut ctx = NssfContext::new();
        ctx.init(100);

        let nsi = ctx
            .nsi_add("http://nrf.example.com", 1, Some(0x010203))
            .unwrap();
        assert_eq!(nsi.s_nssai.sst, 1);
        assert_eq!(nsi.s_nssai.sd, Some(0x010203));
        assert_eq!(ctx.nsi_count(), 1);

        let found = ctx.nsi_find_by_s_nssai(&SNssai::new(1, Some(0x010203)));
        assert!(found.is_some());

        ctx.nsi_remove(nsi.id);
        assert_eq!(ctx.nsi_count(), 0);
    }

    #[test]
    fn test_get_nsi_load() {
        let mut ctx = NssfContext::new();
        ctx.init(100);

        assert_eq!(ctx.get_nsi_load(), 0);

        // Add 10 NSIs
        for i in 0..10 {
            ctx.nsi_add(&format!("http://nrf{i}.example.com"), i as u8, None);
        }

        assert_eq!(ctx.get_nsi_load(), 10); // 10/100 = 10%
    }

    #[test]
    fn test_snssai() {
        let s1 = SNssai::new(1, Some(0x010203));
        let s2 = SNssai::from_sst_sd(1, 0x010203);
        assert_eq!(s1, s2);

        let s3 = SNssai::from_sst_sd(1, 0xFFFFFF);
        assert_eq!(s3.sd, None);
    }

    #[test]
    fn test_nsi_id_is_uuid_not_sequential() {
        let mut ctx = NssfContext::new();
        ctx.init(100);
        let a = ctx.nsi_add("http://nrf", 1, None).unwrap();
        let b = ctx.nsi_add("http://nrf", 2, None).unwrap();
        // UUID v4 string form: 36 chars with 4 hyphens
        assert_eq!(a.nsi_id.len(), 36);
        assert_eq!(a.nsi_id.matches('-').count(), 4);
        assert_ne!(a.nsi_id, b.nsi_id);
        assert!(
            a.nsi_id.parse::<u64>().is_err(),
            "nsiId must not be a pool index"
        );
    }

    /// #1909: the subscription's verified owner survives a restart, and a
    /// snapshot written before #1909 restores it ownerless.
    /// REVERT-VERIFIED: with `owner` dropped from `to_persist_json` the first
    /// assertion fails.
    #[test]
    fn the_subscription_owner_is_persisted_1909() {
        let sub = NssfSubscription {
            subscription_id: "sub-1909".to_string(),
            nf_nssai_availability_uri: "http://127.0.0.1:9/cb".to_string(),
            area: Area::default(),
            onssai: false,
            event: "SNSSAI_STATUS_CHANGE_REPORT".to_string(),
            expiry: None,
            accepted_events: Vec::new(),
            amf_id: None,
            amf_set_id: None,
            owner: Some("aaaaaaaa-1909-4000-8000-0000000000a1".to_string()),
            ..Default::default()
        };
        let doc = sub.to_persist_json();
        assert_eq!(
            NssfSubscription::from_persist_json(&doc).and_then(|s| s.owner),
            sub.owner
        );
        let mut old = doc;
        old.as_object_mut().unwrap().remove("owner");
        assert_eq!(
            NssfSubscription::from_persist_json(&old).unwrap().owner,
            None
        );
    }

    #[test]
    fn test_subscription_store() {
        let mut ctx = NssfContext::new();
        ctx.init(100);

        let tai = Tai {
            plmn_id: PlmnId::new("999", "70"),
            tac: 200,
        };
        let sub = NssfSubscription {
            subscription_id: "sub-1".to_string(),
            nf_nssai_availability_uri: "http://127.0.0.1:9999/cb".to_string(),
            area: Area::of(std::slice::from_ref(&tai)),
            onssai: false,
            event: "SNSSAI_STATUS_CHANGE_REPORT".to_string(),
            expiry: None,
            accepted_events: Vec::new(),
            amf_id: None,
            amf_set_id: None,
            owner: None,
            ..Default::default()
        };
        ctx.subscription_add(sub);
        assert_eq!(ctx.subscription_count(), 1);
        assert!(ctx.subscription_get("sub-1").is_some());

        // Matching: same TAI matches, different TAC does not
        assert_eq!(
            ctx.subscriptions_matching(&Area::of(std::slice::from_ref(&tai)))
                .len(),
            1
        );
        let other = Tai {
            plmn_id: PlmnId::new("999", "70"),
            tac: 999,
        };
        assert!(ctx.subscriptions_matching(&Area::of(&[other])).is_empty());

        assert!(ctx.subscription_remove("sub-1"));
        assert!(!ctx.subscription_remove("sub-1"));
    }

    fn temp_state_path(tag: &str) -> PathBuf {
        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!("nssfd-test-{tag}-{pid}-{nanos}.json"))
    }

    /// Add an NSSAI-availability subscription (and availability data) on a
    /// persisting context, then re-open from the same file (simulated restart)
    /// and confirm both are retained, including the TAI list and matching.
    #[test]
    fn test_nssf_persistence_survives_restart() {
        let path = temp_state_path("restart");
        let _ = std::fs::remove_file(&path);

        let tai = Tai {
            plmn_id: PlmnId::new("999", "70"),
            tac: 200,
        };
        let avail_doc = serde_json::json!({
            "supportedNssaiAvailabilityData": [{
                "tai": {"plmnId": {"mcc": "999", "mnc": "70"}, "tac": "000001"},
                "supportedSnssaiList": [{"sst": 1}]
            }]
        });

        // #2988: 000200-0002ff besides the one area.
        let with_range = serde_json::json!({
            "taiList": [tai_to_json(&tai)],
            "taiRangeList": [{
                "plmnId": {"mcc": "999", "mnc": "70"},
                "tacRangeList": [{"pattern": "^0002[0-9a-fA-F]{2}$"}, {"pattern": "^00030(1|3)$"}]
            }]
        });

        // First lifetime: subscribe + set availability, then drop the context.
        {
            let ctx = NssfContext::with_state_path(&path);
            ctx.subscription_add(NssfSubscription {
                subscription_id: "sub-restart".to_string(),
                nf_nssai_availability_uri: "http://amf:9999/cb".to_string(),
                area: Area::from_json(&with_range).0,
                onssai: true,
                event: "SNSSAI_STATUS_CHANGE_REPORT".to_string(),
                expiry: Some("2030-01-01T00:00:00Z".to_string()),
                accepted_events: Vec::new(),
                amf_id: Some("amf-1".to_string()),
                amf_set_id: None,
                owner: None,
                ..Default::default()
            });
            ctx.set_nssai_availability(
                "amf-1",
                availability_info_from_doc("amf-1", avail_doc.clone()),
            );
        }

        // Second lifetime: a fresh context re-opened from the same file.
        {
            let ctx = NssfContext::with_state_path(&path);
            assert_eq!(ctx.subscription_count(), 1);
            let sub = ctx
                .subscription_get("sub-restart")
                .expect("subscription retained across restart");
            assert_eq!(sub.nf_nssai_availability_uri, "http://amf:9999/cb");
            assert_eq!(sub.event, "SNSSAI_STATUS_CHANGE_REPORT");
            assert_eq!(sub.expiry.as_deref(), Some("2030-01-01T00:00:00Z"));
            assert_eq!(sub.amf_id.as_deref(), Some("amf-1"));
            assert!(sub.onssai);
            assert!(sub.area.contains(&tai));
            for (tac, inside) in [(0x1ff, false), (0x2ff, true), (0x301, true), (0x302, false)] {
                let other = Tai { tac, ..tai.clone() };
                assert_eq!(sub.area.contains(&other), inside, "{tac:06x}");
            }
            // TAI matching still works after restore.
            assert_eq!(
                ctx.subscriptions_matching(&Area::of(std::slice::from_ref(&tai)))
                    .len(),
                1
            );
            // Availability data was retained and is reconstructible.
            let info = ctx
                .get_nssai_availability("amf-1")
                .expect("availability retained across restart");
            assert_eq!(info.supported_snssai_list, vec![SNssai::new(1, None)]);
            assert_eq!(info.doc, avail_doc);
        }

        let _ = std::fs::remove_file(&path);
    }

    /// A subscription removal must also be persisted (no resurrection).
    #[test]
    fn test_nssf_persistence_remove_survives_restart() {
        let path = temp_state_path("remove");
        let _ = std::fs::remove_file(&path);
        {
            let ctx = NssfContext::with_state_path(&path);
            ctx.subscription_add(NssfSubscription {
                subscription_id: "sub-x".to_string(),
                nf_nssai_availability_uri: "http://amf:1/cb".to_string(),
                area: Area::default(),
                onssai: false,
                event: "SNSSAI_STATUS_CHANGE_REPORT".to_string(),
                expiry: None,
                accepted_events: Vec::new(),
                amf_id: None,
                amf_set_id: None,
                owner: None,
                ..Default::default()
            });
            assert!(ctx.subscription_remove("sub-x"));
        }
        {
            let ctx = NssfContext::with_state_path(&path);
            assert!(
                ctx.subscription_get("sub-x").is_none(),
                "removed subscription must not reappear after restart"
            );
            assert_eq!(ctx.subscription_count(), 0);
        }
        let _ = std::fs::remove_file(&path);
    }

    /// No path configured => no file written, context stays in-memory.
    #[test]
    fn test_nssf_no_path_is_pure_memory() {
        let ctx = NssfContext::new();
        ctx.subscription_add(NssfSubscription {
            subscription_id: "s".to_string(),
            nf_nssai_availability_uri: "http://a/cb".to_string(),
            area: Area::default(),
            onssai: false,
            event: "E".to_string(),
            expiry: None,
            accepted_events: Vec::new(),
            amf_id: None,
            amf_set_id: None,
            owner: None,
            ..Default::default()
        });
        ctx.persist(); // no-op without a path
        assert!(ctx.state_path.is_none());
    }

    #[test]
    fn test_availability_entries_per_ta() {
        let doc = serde_json::json!({
            "supportedNssaiAvailabilityData": [
                {
                    "tai": {"plmnId": {"mcc": "999", "mnc": "70"}, "tac": "000001"},
                    "supportedSnssaiList": [{"sst": 1}]
                },
                {
                    "tai": {"plmnId": {"mcc": "999", "mnc": "70"}, "tac": "000002"},
                    "supportedSnssaiList": [{"sst": 2, "sd": "0a0b0c"}]
                }
            ]
        });
        assert_eq!(availability::entries(&doc).len(), 2);

        // get_supported_snssai_for_tai must NOT flatten across TAs
        let mut ctx = NssfContext::new();
        ctx.init(100);
        ctx.set_nssai_availability("amf-x", availability_info_from_doc("amf-x", doc));
        let tai1 = Tai {
            plmn_id: PlmnId::new("999", "70"),
            tac: 1,
        };
        let supported = ctx.get_supported_snssai_for_tai(&tai1);
        assert_eq!(supported, vec![SNssai::new(1, None)]);
    }

    #[test]
    fn test_snssai_tai_json_roundtrip() {
        let s = SNssai::new(7, Some(0x0A0B0C));
        let parsed = snssai_from_json(&snssai_to_json(&s)).unwrap();
        assert_eq!(parsed, s);

        let t = Tai {
            plmn_id: PlmnId::new("001", "01"),
            tac: 0xABC,
        };
        let parsed = tai_from_json(&tai_to_json(&t)).unwrap();
        assert_eq!(parsed.tac, 0xABC);
        assert_eq!(parsed.plmn_id.mcc, "001");

        // Invalid inputs are rejected, not defaulted
        assert!(snssai_from_json(&serde_json::json!({"sd": "010203"})).is_none());
        assert!(snssai_from_json(&serde_json::json!({"sst": 1, "sd": 42})).is_none());
        assert!(tai_from_json(&serde_json::json!({"tac": "000001"})).is_none());
    }

    #[test]
    fn test_roaming_indication() {
        assert_eq!(
            RoamingIndication::from_openapi(1),
            RoamingIndication::NonRoaming
        );
        assert_eq!(
            RoamingIndication::from_openapi(2),
            RoamingIndication::LocalBreakout
        );
        assert_eq!(
            RoamingIndication::from_openapi(3),
            RoamingIndication::HomeRouted
        );
        assert_eq!(RoamingIndication::NonRoaming.to_openapi(), 1);
    }

    /// #94 criterion 2 (call-site half): the availability-authorization policy's
    /// unevaluable path must DENY, and must not have regained a default-allow
    /// fallback.
    ///
    /// A source guard because the property lives on a path no harness can drive:
    /// poisoning the process-global context lock would poison it for every
    /// parallel test in the binary. Lives in `context.rs` rather than `main.rs`
    /// deliberately — a guard that greps its own file matches its own needle,
    /// including the comment explaining it, which this repo has been bitten by.
    #[test]
    fn availability_authorization_has_no_default_allow_fallback() {
        let src = include_str!("main.rs");
        let start = src
            .find("fn check_availability_authorization(")
            .expect("the authorization entry point must exist");
        // Bound the window at the next top-level `fn` so this reads only that
        // function's body rather than the whole file.
        let body = &src[start..];
        let end = body[1..].find("\nfn ").map(|i| i + 1).unwrap_or(body.len());
        let body = &body[..end];

        assert!(
            body.contains("policy_unevaluable_response()"),
            "the unevaluable-policy path must deny via policy_unevaluable_response"
        );
        // The exact expression the old fallback used. Its return is what made a
        // poisoned lock equivalent to "authorization disabled".
        assert!(
            !body.contains("unwrap_or_else(|| (!nf_id.trim().is_empty(), None))"),
            "the default-allow fallback must not come back"
        );
        // And nothing in this function may resolve a missing policy to `true`.
        assert!(
            !body.contains("unwrap_or(true)"),
            "an unevaluable policy must never resolve to authorized"
        );
    }
}
