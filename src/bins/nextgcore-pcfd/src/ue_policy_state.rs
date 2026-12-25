//! The UE policy associations over a restart (#2863).
//!
//! The AMF keeps the association it was given and creates no other one at the next
//! registration, so an association the PCF forgets is a UE without policy updates.
//! With a state file, they are kept in a file of their own beside it
//! (`<state file>.ue-policy`): what [`crate::ue_policy`] holds of each association,
//! the sections each UE has, and the next PTI. The file holds the callback tokens,
//! and like every state file only its owner can read it.
//!
//! The functions of [`crate::ue_policy`] that change a record call `changed`. The
//! file is written by `save`: before a request is answered, before a command leaves
//! for the UE, and when a delivery is over.

use std::path::Path;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock, RwLock};

use nextgcore_core::state_store::{Loaded, StateStore};

use crate::context::{restored_lapse, PcfStateError};
use crate::ue_policy::{
    provision_context_ursp, section_records, ue_policy_remove, ue_policy_store, DeliveryState,
    SectionContent, UePolicyAssociation, NEXT_PTI,
};
use crate::ue_policy_sections::{stored, StoredSections};

/// The version of the document. A new member needs no new one.
const VERSION: u64 = 1;

/// How many changes were made, and how many of them the file holds.
static CHANGES: AtomicU64 = AtomicU64::new(0);
static SAVED: AtomicU64 = AtomicU64::new(0);
/// When the next association without an owner is removed; `i64::MAX`: none is.
static NEXT_LAPSE: AtomicI64 = AtomicI64::new(i64::MAX);

fn store() -> &'static RwLock<StateStore> {
    static STORE: OnceLock<RwLock<StateStore>> = OnceLock::new();
    STORE.get_or_init(|| RwLock::new(StateStore::disabled()))
}

/// The deliveries that were not over when the process ended, or whose result the UDR was
/// not told of: `(polAssoId, delivery generation)`.
fn interrupted() -> &'static Mutex<Vec<(String, u64)>> {
    static LIST: Mutex<Vec<(String, u64)>> = Mutex::new(Vec::new());
    &LIST
}

/// One section a UE holds.
#[derive(serde::Serialize, serde::Deserialize)]
struct HeldSection {
    supi: String,
    mcc: String,
    mnc: String,
    upsc: u16,
    content: Option<SectionContent>,
}

/// The sections in a UePolicySet that this PCF has written.
#[derive(serde::Serialize, serde::Deserialize)]
struct Stored {
    supi: String,
    documents: Vec<StoredSections>,
}

/// Note a change that [`save`] has to write.
pub(crate) fn changed() {
    CHANGES.fetch_add(1, Ordering::SeqCst);
}

/// Write the file if something has changed since it was written. The caller holds no
/// lock of [`crate::ue_policy`].
pub(crate) fn save() {
    let changes = CHANGES.load(Ordering::SeqCst);
    if SAVED.load(Ordering::SeqCst) >= changes {
        return;
    }
    let store = store().read().unwrap_or_else(|e| e.into_inner());
    if !store.is_enabled() {
        return;
    }
    match store.persist_with(snapshot) {
        Ok(()) => {
            SAVED.fetch_max(changes, Ordering::SeqCst);
        }
        Err(e) => log::error!("The UE policy associations were NOT saved: {e}"),
    }
}

fn snapshot() -> serde_json::Value {
    let mut associations: Vec<UePolicyAssociation> = ue_policy_store()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .values()
        .cloned()
        .collect();
    associations.sort_by(|a, b| a.pol_asso_id.cmp(&b.pol_asso_id));
    let mut sections: Vec<HeldSection> = section_records()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .flat_map(|(supi, record)| {
            record
                .iter()
                .map(|((mcc, mnc, upsc), content)| HeldSection {
                    supi: supi.clone(),
                    mcc: mcc.clone(),
                    mnc: mnc.clone(),
                    upsc: *upsc,
                    content: content.clone(),
                })
        })
        .collect();
    sections.sort_by(|a, b| (&a.supi, a.upsc).cmp(&(&b.supi, b.upsc)));
    let mut stored: Vec<Stored> = stored()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .map(|(supi, documents)| Stored {
            supi: supi.clone(),
            documents: documents.clone(),
        })
        .collect();
    stored.sort_by(|a, b| a.supi.cmp(&b.supi));
    serde_json::json!({
        "version": VERSION,
        "associations": associations,
        "sections": sections,
        "stored": stored,
        "nextPti": NEXT_PTI.load(Ordering::SeqCst),
    })
}

/// Keep the associations in the file that belongs to the PCF's state file, and take
/// over those it holds. Returns how many. Called before the SBI server is started.
///
/// `lapse`: an association without an owner, which no AMF may use where identities
/// are required, is removed a day later (#1992).
///
/// A file that cannot be read is an error, as the state file itself is.
pub fn restore(state_file: &Path, lapse: bool) -> Result<usize, PcfStateError> {
    let mut path = state_file.as_os_str().to_owned();
    path.push(".ue-policy");
    let path = std::path::PathBuf::from(path);
    let mut file = StateStore::new(Some(path.clone()));
    let loaded = file.load()?;
    let restored = match &loaded {
        Loaded::Snapshot(doc) => take_over(doc, &path, lapse)?,
        Loaded::Absent => 0,
    };
    *store().write().unwrap_or_else(|e| e.into_inner()) = file;
    // Whatever was held before the file was known, and the lapses given above.
    changed();
    save();
    Ok(restored)
}

fn take_over(doc: &serde_json::Value, path: &Path, lapse: bool) -> Result<usize, PcfStateError> {
    let found = doc.get("version").and_then(|v| v.as_u64()).unwrap_or(0);
    if found > VERSION {
        return Err(PcfStateError::UnsupportedVersion {
            path: path.to_path_buf(),
            found,
            supported: VERSION,
        });
    }
    fn records<T: serde::de::DeserializeOwned>(doc: &serde_json::Value, key: &str) -> Vec<T> {
        doc.get(key)
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
            .filter_map(|v| {
                T::deserialize(v)
                    .map_err(|e| log::warn!("skipping an unreadable UE policy {key} record: {e}"))
                    .ok()
            })
            .collect()
    }

    if let Some(pti) = doc
        .get("nextPti")
        .and_then(|v| v.as_u64())
        .and_then(|v| u8::try_from(v).ok())
        .filter(|pti| {
            (nextgcore_nas::fiveg::ue_policy::PCF_PTI_MIN
                ..=nextgcore_nas::fiveg::ue_policy::PCF_PTI_MAX)
                .contains(pti)
        })
    {
        NEXT_PTI.store(pti, Ordering::SeqCst);
    }
    {
        let mut held = section_records().lock().unwrap_or_else(|e| e.into_inner());
        for s in records::<HeldSection>(doc, "sections") {
            held.entry(s.supi)
                .or_default()
                .insert((s.mcc, s.mnc, s.upsc), s.content);
        }
    }

    for s in records::<Stored>(doc, "stored") {
        stored()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(s.supi, s.documents);
    }

    let now = crate::context::unix_now_secs();
    let mut restored = 0;
    for mut assoc in records::<UePolicyAssociation>(doc, "associations") {
        let id = assoc.pol_asso_id.clone();
        if !restored_lapse(&assoc.owner, &mut assoc.ownerless_until, now, lapse).0 {
            log::warn!("[{id}] dropping a restored ownerless UE policy association: it lapsed");
            continue;
        }
        if let Some(until) = assoc.ownerless_until {
            NEXT_LAPSE.fetch_min(until, Ordering::SeqCst);
        }
        if assoc.delivery_state == DeliveryState::Pending || assoc.store_pending {
            interrupted()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push((id.clone(), assoc.delivery_generation));
        }
        provision_context_ursp(&assoc.supi, assoc.rules.clone());
        ue_policy_store()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, assoc);
        restored += 1;
    }
    Ok(restored)
}

/// The deliveries the restart interrupted, which are to be started again or whose result
/// is to be stored. Each is returned once.
pub(crate) fn take_interrupted() -> Vec<(String, u64)> {
    std::mem::take(&mut *interrupted().lock().unwrap_or_else(|e| e.into_inner()))
}

/// Remove the associations without an owner whose time is over (#1992). Cheap until
/// then; called for each request.
pub(crate) fn sweep_lapsed(now: i64) {
    if now < NEXT_LAPSE.load(Ordering::SeqCst) {
        return;
    }
    let mut next = i64::MAX;
    let mut over = Vec::new();
    for a in ue_policy_store()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .values()
        .filter(|a| a.owner.is_none())
    {
        match a.ownerless_until {
            Some(until) if until <= now => over.push(a.pol_asso_id.clone()),
            Some(until) => next = next.min(until),
            None => {}
        }
    }
    NEXT_LAPSE.store(next, Ordering::SeqCst);
    for id in over {
        log::warn!("[{id}] removing an ownerless UE policy association: it lapsed");
        ue_policy_remove(&id);
        crate::ue_policy::ue_policy_drop_parked_delivery(&id);
    }
    save();
}
