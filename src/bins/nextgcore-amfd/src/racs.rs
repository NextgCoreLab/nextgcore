//! RACS on the AMF: UE radio capability signalling optimisation (nextgcore #570).
//!
//! The AMF side of TS 23.501 §5.4.4.1a, wired to the UCMF of #569:
//!
//! - **Nucmf_UECapabilityManagement consumer** (TS 29.673): Resolve an ID to the
//!   UE radio capability, Assign an ID for a capability, Subscribe to the UCMF's
//!   dictionary notifications. The UCMF is discovered through the NRF.
//! - **NGAP** (TS 38.413 §8.14): answer UE RADIO CAPABILITY ID MAPPING
//!   (procedure 60) and act on UE RADIO CAPABILITY INFO INDICATION (procedure 44);
//!   carry the UE Radio Capability ID (IE 264) in Initial Context Setup Request,
//!   Handover Request and Path Switch Request Acknowledge.
//! - **NAS** (TS 24.501 §5.4.4.1, §5.4.4.2, §5.5.1.2.4, §9.11.3.68/69): give a
//!   UE that set the 5GMM capability RACS bit its network-assigned ID in a
//!   CONFIGURATION UPDATE COMMAND or REGISTRATION ACCEPT, and the deletion
//!   indication when the UCMF deleted the ID it holds.
//!
//! **Byte contract** (nextg `specs/gnb-racs-other-messages-254.md`): NGAP carries
//! the TS 24.501 §9.11.3.68 *value* octets; the Nucmf `PlmnAssiUeRadioCapId` /
//! `ManAssiUeRadioCapId` (TS 29.571 `Bytes`) is base64 of the whole IE, IEI
//! `0x67` and length included. The AMF strips or prepends those two octets and
//! never re-encodes from the digit string. Every ID held in this module is in the
//! value-octet form.

use base64::Engine;
use nextgcore_ngap_gen::generated as ngap_gen;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{LazyLock, Mutex};

/// IEI of the UE radio capability ID IE (TS 24.501 §9.11.3.68), in the REGISTRATION
/// REQUEST, REGISTRATION ACCEPT and CONFIGURATION UPDATE COMMAND.
pub const IEI_UE_RADIO_CAPABILITY_ID: u8 = 0x67;
/// The NAS message the RACS IEs go into: the half-octet IEI of the UE radio
/// capability ID deletion indication (TS 24.501 §9.11.3.69) differs per message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NasMessage {
    /// REGISTRATION ACCEPT: IEI E- (TS 24.501 table 8.2.7.1.1).
    RegistrationAccept,
    /// CONFIGURATION UPDATE COMMAND: IEI A- (TS 24.501 table 8.2.19.1.1).
    ConfigurationUpdateCommand,
}

impl NasMessage {
    /// Half-octet IEI of the deletion indication, the value going in the low nibble.
    pub fn deletion_iei(self) -> u8 {
        match self {
            NasMessage::RegistrationAccept => 0xE0,
            NasMessage::ConfigurationUpdateCommand => 0xA0,
        }
    }
}
/// "Network-assigned UE radio capability IDs deletion requested" (§9.11.3.69).
pub const DELETION_REQUESTED: u8 = 0x01;
/// The RACS bit of the 5GMM capability IE: octet 4, bit 8 (TS 24.501 §9.11.3.1),
/// i.e. bit 8 of the second contents octet.
const GMM_CAPABILITY_RACS_BIT: u8 = 0x80;

/// The UCMF's Nucmf_UECapabilityManagement API root (TS 29.673 §6.1.1).
const UECM_API: &str = "/nucmf-uecm/v1";
/// `application/vnd.3gpp.ngap` binary part (TS 29.673 §6.1.2.4).
const CONTENT_NGAP: &str = "application/vnd.3gpp.ngap";
/// Bound of the AMF's ID → capability cache. The UCMF is the authority; the cache
/// only saves a round trip per mapping request, so a modest bound is enough.
const CACHE_CAPACITY: usize = 1024;
/// Bound of the set of RETIRED IDs (#747): the UCMF's deletion notifications and
/// the authoritative 404s (see [`retire`](Cache::retire)). A FIFO rather than
/// unbounded. Four times the cache: a UE can still hold an ID the cache has long
/// forgotten, and the entry is what tells it to delete it.
const DELETED_CAPACITY: usize = 4 * CACHE_CAPACITY;

/// Bound of the set of UNRESOLVED IDs: manufacturer-assigned IDs a Resolve
/// answered 404 for (#925 review MINOR 1).
///
/// Its own FIFO, separate from the retired set, because its entries are driven
/// by whatever IDs a gNB presents: sharing one FIFO let a flood of random IDs
/// evict every genuine deletion, and those are what make a UE holding a deleted
/// ID get the deletion indication.
const UNRESOLVED_CAPACITY: usize = CACHE_CAPACITY;

/// How long a manufacturer-assigned ID's 404 suppresses another Resolve (#925
/// review MAJOR 1).
///
/// A manufacturer-assigned entry can be provisioned at the UCMF at any time
/// (TS 29.675 Nucmf_Provisioning), and TS 23.501 §5.4.4.1a NOTE 3 has the AMF
/// ask the UCMF again when a UE presents such an ID. So its 404 is a negative
/// CACHE, not a retirement: it saves the round trips of a gNB retrying within
/// the minute, and expires. A `CREATION_OF_DICTIONARY_ENTRY` notification
/// clears it at once.
const UNRESOLVED_TTL: std::time::Duration = std::time::Duration::from_secs(60);

// ---------------------------------------------------------------------------
// ID forms
// ---------------------------------------------------------------------------

/// Value octets → the Nucmf (TS 29.571) form: base64 of `0x67`, length, value.
pub fn to_nucmf(value: &[u8]) -> Option<String> {
    if value.is_empty() || value.len() > 255 {
        return None;
    }
    let mut ie = Vec::with_capacity(value.len() + 2);
    ie.push(IEI_UE_RADIO_CAPABILITY_ID);
    ie.push(value.len() as u8);
    ie.extend_from_slice(value);
    Some(base64::engine::general_purpose::STANDARD.encode(ie))
}

/// The Nucmf form → value octets, after checking the IEI and the length octet.
pub fn from_nucmf(nucmf: &str) -> Option<Vec<u8>> {
    let ie = base64::engine::general_purpose::STANDARD
        .decode(nucmf.trim())
        .ok()?;
    match ie.as_slice() {
        [IEI_UE_RADIO_CAPABILITY_ID, len, value @ ..]
            if !value.is_empty() && *len as usize == value.len() =>
        {
            Some(value.to_vec())
        }
        _ => None,
    }
}

/// Whether the ID is PLMN-assigned: its Type Field digit, the first digit and so
/// the low nibble of the first value octet, is 1 (TS 23.003 §29.2).
pub fn is_plmn_assigned(value: &[u8]) -> bool {
    value.first().is_some_and(|o| o & 0x0F == 1)
}

/// The Version ID of a PLMN-assigned ID: digits 2 and 3 (TS 23.003 §29.2), which
/// sit in the high nibble of octet 1 and the low nibble of octet 2.
pub fn version_id(value: &[u8]) -> Option<u8> {
    if !is_plmn_assigned(value) || value.len() < 2 {
        return None;
    }
    Some((value[0] & 0xF0) | (value[1] & 0x0F))
}

/// The Type Allocation Code of a PEI (`imei-<15>` / `imeisv-<16>`): its first 8
/// digits (TS 23.003 §6.2), which Assign keys the capability on (TS 29.673 §5.2.2.3).
pub fn tac_from_pei(pei: &str) -> Option<String> {
    let digits = pei
        .strip_prefix("imeisv-")
        .or_else(|| pei.strip_prefix("imei-"))?;
    let tac: String = digits.chars().take(8).collect();
    (tac.len() == 8 && tac.chars().all(|c| c.is_ascii_digit())).then_some(tac)
}

/// Whether a 5GMM capability IE's contents (TS 24.501 §9.11.3.1, after IEI and
/// length) set the RACS bit, octet 4 bit 8.
pub fn gmm_capability_supports_racs(contents: &[u8]) -> bool {
    contents
        .get(1)
        .is_some_and(|o| o & GMM_CAPABILITY_RACS_BIT != 0)
}

// ---------------------------------------------------------------------------
// The AMF's dictionary cache and the UCMF's deletions
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Cache {
    entries: HashMap<Vec<u8>, Vec<u8>>,
    order: VecDeque<Vec<u8>>,
    /// IDs the UCMF deleted (DELETION_OF_PLMN_ASSIGNED_IDS) or retired with a Version
    /// ID change: a UE still holding one gets the deletion indication, and the ID is
    /// no longer put in NGAP.
    deleted: HashSet<Vec<u8>>,
    /// Insertion order of `deleted`, for its FIFO bound (#747).
    deleted_order: VecDeque<Vec<u8>>,
    /// Manufacturer-assigned IDs a Resolve answered 404 for, with when, so the
    /// negative expires after [`UNRESOLVED_TTL`] (#925 review MAJOR 1).
    unresolved: HashMap<Vec<u8>, std::time::Instant>,
    /// Insertion order of `unresolved`, for its own FIFO bound.
    unresolved_order: VecDeque<Vec<u8>>,
    /// The UCMF's current Version ID, when a NEW_VERSION_ID notification told us.
    current_version: Option<u8>,
    /// Bumped by every `CREATION_OF_DICTIONARY_ENTRY` (#925 re-review MINOR C).
    /// A Resolve reads it before it asks and passes it back when it records a
    /// 404; a 404 whose epoch is stale is dropped, because a creation notice has
    /// since said the dictionary changed.
    creation_epoch: u64,
    /// #748: the Type Allocation Code each cached ID is assigned under (TS 29.673
    /// `DicEntryData.typeAllocationCode`), so a deletion keyed on TACs finds them.
    tacs: HashMap<Vec<u8>, String>,
    /// #748: a notification retired IDs since the NGAP task last looked, so UEs may
    /// need a new one, or the deletion indication (TS 23.501 §5.4.4.1a).
    reassignment: bool,
    /// #3344: the TACs of the "UE Manufacturer Assigned operation requested list"
    /// (TS 23.501 §5.4.4.1a). They stay until the UCMF takes them out.
    manufacturer_tacs: HashSet<String>,
}

/// The AMF's RACS state. Process-global, with its lock declared beside it.
static RACS: LazyLock<Mutex<Cache>> = LazyLock::new(|| Mutex::new(Cache::default()));

fn with_cache<T>(f: impl FnOnce(&mut Cache) -> T) -> T {
    let mut guard = RACS.lock().unwrap_or_else(|e| e.into_inner());
    f(&mut guard)
}

/// The cached UE radio capability for an ID, if any.
pub fn cache_get(id: &[u8]) -> Option<Vec<u8>> {
    with_cache(|c| c.entries.get(id).cloned())
}

/// Cache a mapping learnt from the UCMF (Resolve or Assign).
pub fn cache_put(id: &[u8], capability: &[u8]) {
    with_cache(|c| {
        if c.entries.insert(id.to_vec(), capability.to_vec()).is_none() {
            c.order.push_back(id.to_vec());
            while c.order.len() > CACHE_CAPACITY {
                if let Some(old) = c.order.pop_front() {
                    c.entries.remove(&old);
                    c.tacs.remove(&old);
                }
            }
        }
        if c.deleted.remove(id) {
            c.deleted_order.retain(|o| o != id);
        }
        c.clear_unresolved(id);
    });
}

/// [`cache_put`], recording the TAC the ID is assigned under (#748).
pub fn cache_put_with_tac(id: &[u8], capability: &[u8], tac: &str) {
    cache_put(id, capability);
    with_cache(|c| {
        if c.entries.contains_key(id) {
            c.tacs.insert(id.to_vec(), tac.to_string());
        }
    });
}

/// #748: whether a notification retired IDs since the last call. Taken once: the
/// NGAP task then re-assigns, or requests the deletion (TS 23.501 §5.4.4.1a).
pub fn take_reassignment() -> bool {
    with_cache(|c| std::mem::take(&mut c.reassignment))
}

/// #3344: whether UEs of this type are requested to use manufacturer-assigned IDs
/// (the "UE Manufacturer Assigned operation requested list" of TS 23.501
/// §5.4.4.1a). They are assigned no ID.
pub fn uses_manufacturer_ids(tac: &str) -> bool {
    with_cache(|c| c.manufacturer_tacs.contains(tac))
}

/// Whether `ue` may no longer use the ID it holds: the ID is retired, or it is
/// PLMN-assigned and the UE is of a type that uses manufacturer-assigned IDs. The
/// ID itself stays valid then, since UEs of other types can hold the same one.
pub fn is_withdrawn(ue: &crate::context::AmfUe) -> bool {
    ue.ue_radio_capability_id.as_deref().is_some_and(|id| {
        is_retired(id)
            || (is_plmn_assigned(id)
                && ue
                    .pei
                    .as_deref()
                    .and_then(tac_from_pei)
                    .is_some_and(|tac| uses_manufacturer_ids(&tac)))
    })
}

impl Cache {
    /// Record that the UCMF has no entry for the manufacturer-assigned `id`
    /// right now (#925 review MAJOR 1): a bounded negative cache entry that
    /// expires after [`UNRESOLVED_TTL`], NOT a retirement — nothing is told to
    /// delete the ID, and the next Resolve past the TTL asks again.
    fn note_unresolved(&mut self, id: &[u8]) {
        if self
            .unresolved
            .insert(id.to_vec(), std::time::Instant::now())
            .is_none()
        {
            self.unresolved_order.push_back(id.to_vec());
            while self.unresolved_order.len() > UNRESOLVED_CAPACITY {
                if let Some(old) = self.unresolved_order.pop_front() {
                    self.unresolved.remove(&old);
                }
            }
        }
    }

    /// Drop `id`'s negative-cache entry, if any.
    fn clear_unresolved(&mut self, id: &[u8]) {
        if self.unresolved.remove(id).is_some() {
            self.unresolved_order.retain(|o| o != id);
        }
    }

    /// Whether `id`'s 404 is still within [`UNRESOLVED_TTL`].
    fn unresolved_recently(&self, id: &[u8]) -> bool {
        self.unresolved
            .get(id)
            .is_some_and(|at| at.elapsed() < UNRESOLVED_TTL)
    }

    /// Retire `id`, evicting the oldest retired ID past [`DELETED_CAPACITY`] (#747).
    fn retire(&mut self, id: &[u8]) {
        if self.deleted.insert(id.to_vec()) {
            self.deleted_order.push_back(id.to_vec());
            while self.deleted_order.len() > DELETED_CAPACITY {
                if let Some(old) = self.deleted_order.pop_front() {
                    self.deleted.remove(&old);
                }
            }
        }
    }
}

/// Whether asking the UCMF about `id` again is pointless right now: it is
/// recorded deleted (a UCMF notification, or an authoritative 404 for a
/// PLMN-assigned ID), or a manufacturer-assigned ID whose 404 is still within
/// `UNRESOLVED_TTL`.
///
/// Unlike [`is_retired`], an ID under an old Version ID is not included: the UCMF
/// may still map it until it purges.
///
/// #925 review MAJOR 1: the manufacturer-assigned half is deliberately a
/// time-bounded negative cache. A permanent one meant an ID presented before the
/// UCMF was provisioned was never looked up again, so RACS stayed dead for that
/// model.
pub fn is_known_deleted(id: &[u8]) -> bool {
    with_cache(|c| c.deleted.contains(id) || c.unresolved_recently(id))
}

/// Test seam: age every negative-cache entry by [`UNRESOLVED_TTL`], so a test can
/// show the expiry without sleeping.
#[cfg(test)]
pub(crate) fn expire_unresolved_for_tests() {
    with_cache(|c| {
        let then = std::time::Instant::now() - UNRESOLVED_TTL - std::time::Duration::from_secs(1);
        for at in c.unresolved.values_mut() {
            *at = then;
        }
    });
}

/// The dictionary generation: bumped by every `CREATION_OF_DICTIONARY_ENTRY`
/// (#925 re-review MINOR C). Read it before asking the UCMF and pass it to
/// [`ucmf_resolve_at`], so a 404 that crosses a creation notice is dropped
/// instead of undoing it.
pub fn creation_epoch() -> u64 {
    with_cache(|c| c.creation_epoch)
}

/// Test seam: record a 404 negative for `id` without a UCMF.
#[cfg(test)]
pub(crate) fn note_unresolved_for_tests(id: &[u8]) {
    with_cache(|c| c.note_unresolved(id));
}

/// How many 404 negatives are held, for tests.
#[cfg(test)]
pub(crate) fn unresolved_len() -> usize {
    with_cache(|c| c.unresolved.len())
}

/// The bound of the negative cache, for tests.
#[cfg(test)]
pub(crate) const UNRESOLVED_CAPACITY_FOR_TESTS: usize = UNRESOLVED_CAPACITY;

/// How many retired IDs are held (#747: bounded by [`DELETED_CAPACITY`]).
#[cfg(test)]
pub(crate) fn deleted_len() -> usize {
    with_cache(|c| c.deleted.len())
}

/// The bound of the retired-ID set, for tests.
#[cfg(test)]
pub(crate) const DELETED_CAPACITY_FOR_TESTS: usize = DELETED_CAPACITY;

/// Whether the AMF must no longer use `id` (deleted at the UCMF, or a PLMN-assigned
/// ID under a Version ID other than the current one).
pub fn is_retired(id: &[u8]) -> bool {
    with_cache(|c| {
        c.deleted.contains(id)
            || matches!(
                (c.current_version, version_id(id)),
                (Some(current), Some(v)) if v != current
            )
    })
}

/// The UE radio capability ID a `newDicEntries` entry names, if it names one
/// (TS 29.673 `DicEntryData`: `plmnAssiUeRadioCapId` or `manAssiUeRadioCapId`;
/// an entry may instead carry only a `typeAllocationCode`).
fn created_entry_id(entry: &serde_json::Value) -> Option<Vec<u8>> {
    entry
        .as_str()
        .or_else(|| {
            entry
                .get("plmnAssiUeRadioCapId")
                .or_else(|| entry.get("manAssiUeRadioCapId"))
                .and_then(|x| x.as_str())
        })
        .and_then(from_nucmf)
}

/// Apply a UCMF notification (TS 29.673 §5.2.2.4, `UcmfNotification`).
/// Returns the IDs it retired, for the log.
pub fn apply_notification(body: &serde_json::Value) -> Vec<Vec<u8>> {
    let event = body.get("eventType").and_then(|e| e.as_str()).unwrap_or("");
    match event {
        "DELETION_OF_PLMN_ASSIGNED_IDS" => {
            let mut ids: Vec<Vec<u8>> = body
                .pointer("/manAssOpRequestlist/plmnAssiUeRadioCapId")
                .and_then(|l| l.as_array())
                .map(|l| {
                    l.iter()
                        .filter_map(|v| v.as_str().and_then(from_nucmf))
                        .collect()
                })
                .unwrap_or_default();
            // #748: TS 29.673 `ManAssOpRequestlist` is oneOf the IDs or a
            // `typeAllocationCode` list: every PLMN-assigned ID under those TACs.
            let tacs: Vec<String> = body
                .pointer("/manAssOpRequestlist/typeAllocationCode")
                .and_then(|l| l.as_array())
                .map(|l| {
                    l.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            with_cache(|c| {
                ids.extend(
                    c.tacs
                        .iter()
                        .filter(|(id, tac)| is_plmn_assigned(id) && tacs.contains(tac))
                        .map(|(id, _)| id.clone()),
                );
                for id in &ids {
                    c.entries.remove(id);
                    c.order.retain(|o| o != id);
                    c.tacs.remove(id);
                    c.retire(id);
                }
                c.reassignment = true;
                c.manufacturer_tacs.extend(tacs);
            });
            ids
        }
        "NEW_VERSION_ID_OF_PLMN_ASSIGNED_IDs" => {
            let Some(v) = body.get("versionId").and_then(|v| v.as_u64()) else {
                return Vec::new();
            };
            let v = v as u8;
            // TS 23.501 §5.4.4.1a: purge the old Version ID's entries first.
            with_cache(|c| {
                c.current_version = Some(v);
                let stale: Vec<Vec<u8>> = c
                    .entries
                    .keys()
                    .filter(|id| version_id(id).is_some_and(|x| x != v))
                    .cloned()
                    .collect();
                for id in &stale {
                    c.entries.remove(id);
                    c.order.retain(|o| o != id);
                    c.tacs.remove(id);
                }
                // #748: every UE holding an ID of another Version ID needs a new one.
                c.reassignment = true;
                // #747: a retired ID under an older Version ID needs no entry of its
                // own any more: `is_retired` retires the whole Version ID.
                c.deleted.retain(|id| version_id(id).is_none_or(|x| x == v));
                let deleted = &c.deleted;
                c.deleted_order.retain(|id| deleted.contains(id));
                stale
            })
        }
        // #925 review MAJOR 1: a creation notice must undo the negatives it
        // contradicts, or the Mapping path's short-circuit outlives the reason
        // for it. The IDs it names are cleared; a notice that names none clears
        // every 404 negative, since any of them may be what was provisioned.
        "CREATION_OF_DICTIONARY_ENTRY" => {
            let entries = body
                .pointer("/newDicEntries")
                .and_then(|l| l.as_array())
                .map(Vec::as_slice)
                .unwrap_or_default();
            let created: Vec<Vec<u8>> = entries.iter().filter_map(created_entry_id).collect();
            // #3344: TS 29.673 has no event for a TAC taken out of the list. A new
            // PLMN-assigned ID for the type says that the UCMF assigns again.
            let assigned_again: Vec<&str> = entries
                .iter()
                .filter(|e| e.get("plmnAssiUeRadioCapId").is_some())
                .filter_map(|e| e.get("typeAllocationCode")?.as_str())
                .collect();
            // #925 re-review MINOR B: the rule, stated once. An entry that names
            // an ID clears exactly that ID. An entry that names NONE — the
            // `DicEntryData` shape that carries only a `typeAllocationCode`, and a
            // notification with no `newDicEntries` at all — says only "something
            // was created", so every negative may now be wrong and all of them
            // go. Mixed lists take the cautious reading: one unnamed entry clears
            // all. Only `unresolved` is cleared that way, so authoritative
            // deletions are untouched, and the re-asks are gNB-driven and capped
            // at 16 Resolves in flight.
            let names_everything = !entries.is_empty() && created.len() == entries.len();
            with_cache(|c| {
                for tac in assigned_again {
                    c.manufacturer_tacs.remove(tac);
                }
                if !names_everything {
                    c.unresolved.clear();
                    c.unresolved_order.clear();
                }
                for id in &created {
                    c.clear_unresolved(id);
                    if c.deleted.remove(id) {
                        c.deleted_order.retain(|o| o != id);
                    }
                }
                // #925 re-review MINOR C: a Resolve that started before this
                // notification and answers 404 after it must not re-add what the
                // notification just cleared.
                c.creation_epoch = c.creation_epoch.wrapping_add(1);
            });
            // Nothing was RETIRED by this notification.
            Vec::new()
        }
        _ => Vec::new(),
    }
}

/// Serialises every test that touches [`RACS`], declared beside it.
#[cfg(test)]
pub(crate) static RACS_TEST_LOCK: Mutex<()> = Mutex::new(());

#[cfg(test)]
pub(crate) fn reset_for_tests() {
    with_cache(|c| *c = Cache::default());
}

// ---------------------------------------------------------------------------
// NAS
// ---------------------------------------------------------------------------

/// What a REGISTRATION ACCEPT or CONFIGURATION UPDATE COMMAND delivers (#889).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RacsDelivery {
    /// The UE radio capability ID IE, with this ID (§9.11.3.68).
    Id(Vec<u8>),
    /// The UE radio capability ID deletion indication (§9.11.3.69).
    Deletion,
}

/// The RACS IEs of the NAS message last built for a UE, until its COMPLETE (#889).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RacsInFlight {
    pub delivery: RacsDelivery,
    /// Set when the message's retransmission timer is armed
    /// ([`arm_in_flight`]). A later arming for another message drops the marker.
    pub armed: bool,
}

/// What a REGISTRATION REQUEST says in the NG-RAN-RCU bit of its 5GS update type IE
/// (TS 24.501 §9.11.3.9A), and whether it names the ID of the new radio capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RadioCapabilityUpdate {
    #[default]
    NotNeeded,
    NeededWithId,
    NeededWithoutId,
}

/// The registration is accepted: if its request asked for a UE radio capability update, the
/// stored capability is deleted with what was derived from it, and so is the ID, unless the
/// request gave the new one (TS 24.501 §5.5.1.2.4, TS 23.501 §5.4.4.1a). The NG-RAN then gets
/// no old capability and asks the UE.
fn delete_outdated_capability(ue: &mut crate::context::AmfUe) {
    let update = std::mem::take(&mut ue.radio_capability_update);
    if update == RadioCapabilityUpdate::NotNeeded {
        return;
    }
    ue.ue_radio_capability.clear();
    ue.ue_radio_capability_for_paging.clear();
    if update == RadioCapabilityUpdate::NeededWithoutId {
        ue.ue_radio_capability_id = None;
        ue.ue_radio_capability_id_known_to_ue = false;
    }
}

/// The RACS IEs to append to a REGISTRATION ACCEPT or CONFIGURATION UPDATE COMMAND
/// for a UE (TS 24.501 §5.5.1.2.4, §5.4.4.2).
///
/// Only for a UE that set the RACS bit. A retired ID is dropped from the context,
/// and the deletion indication (§9.11.3.69) is owed until the UE acknowledges it.
/// An ID the UE does not hold yet (one the AMF learnt from the UCMF) is sent
/// (§9.11.3.68).
///
/// #889: nothing counts as delivered here. TS 24.501 §5.5.1.2.4 / §5.5.1.3.4 and
/// §5.4.4.3 make the ID valid only on the REGISTRATION COMPLETE or CONFIGURATION
/// UPDATE COMPLETE, so what was sent is recorded in `racs_in_flight` and
/// committed by [`commit_in_flight`]. A command that is aborted (§5.4.4.6: a
/// REGISTRATION REQUEST, T3555 exhaustion, a lower layer failure) leaves it owed,
/// and the next message carries it again.
pub fn nas_ies_for(ue: &mut crate::context::AmfUe, message: NasMessage) -> Vec<u8> {
    ue.racs_in_flight = None;
    if message == NasMessage::RegistrationAccept {
        delete_outdated_capability(ue);
    }
    if !ue.racs_supported {
        return Vec::new();
    }
    if is_withdrawn(ue) {
        ue.ue_radio_capability_id = None;
        ue.ue_radio_capability_id_known_to_ue = false;
        ue.ue_radio_capability_id_deletion_owed = true;
    }
    let mut out = Vec::new();
    let delivery = match ue.ue_radio_capability_id.clone() {
        Some(id) if !ue.ue_radio_capability_id_known_to_ue && id.len() <= 255 => {
            out.push(IEI_UE_RADIO_CAPABILITY_ID);
            out.push(id.len() as u8);
            out.extend_from_slice(&id);
            RacsDelivery::Id(id)
        }
        _ if ue.ue_radio_capability_id_deletion_owed => {
            out.push(message.deletion_iei() | DELETION_REQUESTED);
            RacsDelivery::Deletion
        }
        _ => return out,
    };
    ue.racs_in_flight = Some(RacsInFlight {
        delivery,
        armed: false,
    });
    out
}

/// The retransmission timer of a NAS message was armed (#889): RACS IEs built
/// for it stay with it; ones left from an earlier message are dropped, because
/// that message's procedure is over or replaced.
pub fn arm_in_flight(ue: &mut crate::context::AmfUe) {
    match &mut ue.racs_in_flight {
        Some(f) if !f.armed => f.armed = true,
        Some(_) => ue.racs_in_flight = None,
        None => {}
    }
}

/// The REGISTRATION COMPLETE or CONFIGURATION UPDATE COMPLETE for the pending
/// message came (#889): what it carried is now delivered. An ID replaced since
/// (a newer one from the UCMF) is not marked known.
pub fn commit_in_flight(ue: &mut crate::context::AmfUe) {
    let Some(f) = ue.racs_in_flight.take() else {
        return;
    };
    if !f.armed {
        return;
    }
    match f.delivery {
        RacsDelivery::Id(id) => {
            if ue.ue_radio_capability_id.as_deref() == Some(id.as_slice()) {
                ue.ue_radio_capability_id_known_to_ue = true;
            }
            // The new ID replaces the UE's network-assigned one (§5.4.4.3).
            ue.ue_radio_capability_id_deletion_owed = false;
        }
        RacsDelivery::Deletion => ue.ue_radio_capability_id_deletion_owed = false,
    }
}

// ---------------------------------------------------------------------------
// NGAP
// ---------------------------------------------------------------------------

/// The UE Radio Capability ID of a UE RADIO CAPABILITY ID MAPPING REQUEST
/// (TS 38.413 §9.2.13.4), or `None` when it is not one or carries none.
pub fn decode_mapping_request(pdu: &[u8]) -> Option<Vec<u8>> {
    let ngap_gen::NGAP_PDU::InitiatingMessage(m) = nextgcore_ngap_gen::decode(pdu).ok()? else {
        return None;
    };
    let ngap_gen::InitiatingMessageValue::Id_UERadioCapabilityIDMapping(req) = m.value else {
        return None;
    };
    use ngap_gen::UERadioCapabilityIDMappingRequestProtocolIEs_EntryValue as Ie;
    // The ID is the request's only IE (§9.2.13.4).
    req.protocol_i_es
        .0
        .into_iter()
        .map(|e| match e.value {
            Ie::Id_UERadioCapabilityID(id) => id.0,
        })
        .next()
}

/// UE RADIO CAPABILITY ID MAPPING RESPONSE (TS 38.413 §9.2.13.5): the ID (reject)
/// and the UE radio capability mapped to it (ignore), both mandatory.
pub fn build_mapping_response(id: &[u8], capability: &[u8]) -> Option<Vec<u8>> {
    use ngap_gen::{
        UERadioCapabilityIDMappingResponseProtocolIEs_Entry as Entry,
        UERadioCapabilityIDMappingResponseProtocolIEs_EntryValue as Ie,
    };
    let ies = vec![
        Entry {
            id: ngap_gen::ProtocolIE_ID(ngap_gen::ID_UE_RADIO_CAPABILITY_ID),
            criticality: ngap_gen::Criticality(ngap_gen::Criticality::REJECT),
            value: Ie::Id_UERadioCapabilityID(ngap_gen::UERadioCapabilityID(id.to_vec())),
        },
        Entry {
            id: ngap_gen::ProtocolIE_ID(ngap_gen::ID_UE_RADIO_CAPABILITY),
            criticality: ngap_gen::Criticality(ngap_gen::Criticality::IGNORE),
            value: Ie::Id_UERadioCapability(ngap_gen::UERadioCapability(capability.to_vec())),
        },
    ];
    let pdu = ngap_gen::NGAP_PDU::SuccessfulOutcome(ngap_gen::SuccessfulOutcome {
        procedure_code: ngap_gen::ProcedureCode(ngap_gen::ID_UE_RADIO_CAPABILITY_ID_MAPPING),
        criticality: ngap_gen::Criticality(ngap_gen::Criticality::REJECT),
        value: ngap_gen::SuccessfulOutcomeValue::Id_UERadioCapabilityIDMapping(
            ngap_gen::UERadioCapabilityIDMappingResponse {
                protocol_i_es: ngap_gen::UERadioCapabilityIDMappingResponseProtocolIEs(ies),
            },
        ),
    });
    nextgcore_ngap_gen::encode(&pdu)
        .map_err(|e| log::error!("Failed to encode UE Radio Capability ID Mapping Response: {e:?}"))
        .ok()
}

/// What a UE RADIO CAPABILITY INFO INDICATION (TS 38.413 §9.2.13.1) carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InfoIndication {
    pub amf_ue_ngap_id: u64,
    pub ran_ue_ngap_id: u32,
    /// UE Radio Capability (IE 117), the TS 38.331 UERadioAccessCapabilityInformation.
    pub capability: Vec<u8>,
    /// UE Radio Capability for Paging (IE 118), octet for octet, when it is there.
    pub for_paging: Option<Vec<u8>>,
}

/// The longest UE Radio Capability for Paging that is kept. It goes to every gNB that pages the
/// UE. What TS 38.331 and TS 36.331 put in one are lists of bands, some tens of octets.
const MAX_PAGING_CAPABILITY: usize = 2048;

/// Decode a UE RADIO CAPABILITY INFO INDICATION. `None` when it is not one, when a
/// mandatory IE (both UE NGAP IDs and the capability, §9.2.13.1) is missing, or when it has a
/// not-comprehended IE with criticality reject. Other IEs and extensions of a later release are
/// skipped (§10.3.4.2).
pub fn decode_info_indication(pdu: &[u8]) -> Option<InfoIndication> {
    use ngap_gen::UERadioCapabilityInfoIndicationProtocolIEs_EntryValue as Ie;
    let (_, ies, reject, _) =
        crate::ngap_asn1::decode_initiating(pdu, "UE Radio Capability Info Indication", |value| {
            match value {
                ngap_gen::InitiatingMessageValue::Id_UERadioCapabilityInfoIndication(ind) => {
                    Some(ind.protocol_i_es.0)
                }
                _ => None,
            }
        })?;
    if !reject.is_empty() {
        return None;
    }
    let (mut amf, mut ran, mut cap) = (None, None, None);
    for e in ies {
        match e.value {
            Ie::Id_AMF_UE_NGAP_ID(v) => amf = Some(v.0),
            Ie::Id_RAN_UE_NGAP_ID(v) => ran = Some(v.0),
            Ie::Id_UERadioCapability(v) => cap = Some(v.0),
            _ => {}
        }
    }
    let for_paging =
        crate::ngap_asn1::find_protocol_ie_value(pdu, ngap_gen::ID_UE_RADIO_CAPABILITY_FOR_PAGING)
            .filter(|value| {
                let fits = value.len() <= MAX_PAGING_CAPABILITY;
                if !fits {
                    log::warn!(
                        "UE Radio Capability for Paging of {} octets is not kept, the limit is \
                 {MAX_PAGING_CAPABILITY}",
                        value.len()
                    );
                }
                fits
            });
    Some(InfoIndication {
        amf_ue_ngap_id: amf?,
        ran_ue_ngap_id: ran?,
        capability: cap?,
        for_paging,
    })
}

/// Add the UE Radio Capability ID (IE 264, criticality reject) to an encoded
/// Initial Context Setup Request, Handover Request or Path Switch Request
/// Acknowledge, and — to an Initial Context Setup Request only, when the AMF holds
/// no usable ID — the UE Radio Capability (IE 117, ignore), so the NG-RAN need not
/// ask the UE (TS 23.501 §5.4.4.1).
///
/// IE 264 is appended: in all three object sets it follows every IE the AMF emits.
/// IE 117 is inserted before the first ICS IE that follows it in the object set
/// (`IndexToRFSP`, `MaskedIMEISV`, `NAS-PDU`, …). Returns `pdu` unchanged when
/// there is nothing to add or it is none of the three messages.
pub fn add_capability_ies(pdu: Vec<u8>, id: Option<&[u8]>, capability: Option<&[u8]>) -> Vec<u8> {
    let id = id.filter(|i| !i.is_empty() && !is_retired(i));
    let capability = if id.is_some() {
        None
    } else {
        capability.filter(|c| !c.is_empty())
    };
    if id.is_none() && capability.is_none() {
        return pdu;
    }
    let Ok(mut decoded) = nextgcore_ngap_gen::decode(&pdu) else {
        return pdu;
    };
    let reject = || ngap_gen::Criticality(ngap_gen::Criticality::REJECT);
    let changed = match &mut decoded {
        ngap_gen::NGAP_PDU::InitiatingMessage(m) => match &mut m.value {
            ngap_gen::InitiatingMessageValue::Id_InitialContextSetup(req) => {
                use ngap_gen::{
                    InitialContextSetupRequestProtocolIEs_Entry as Entry,
                    InitialContextSetupRequestProtocolIEs_EntryValue as Ie,
                };
                let ies = &mut req.protocol_i_es.0;
                if let Some(cap) = capability {
                    // The ICS IEs after id-UERadioCapability (117) in the object set
                    // that the AMF can emit.
                    const AFTER: [u16; 3] = [
                        ngap_gen::ID_INDEX_TO_RFSP,
                        ngap_gen::ID_MASKED_IMEISV,
                        ngap_gen::ID_NAS_PDU,
                    ];
                    let at = ies
                        .iter()
                        .position(|e| AFTER.contains(&e.id.0))
                        .unwrap_or(ies.len());
                    ies.insert(
                        at,
                        Entry {
                            id: ngap_gen::ProtocolIE_ID(ngap_gen::ID_UE_RADIO_CAPABILITY),
                            criticality: ngap_gen::Criticality(ngap_gen::Criticality::IGNORE),
                            value: Ie::Id_UERadioCapability(ngap_gen::UERadioCapability(
                                cap.to_vec(),
                            )),
                        },
                    );
                }
                if let Some(id) = id {
                    ies.push(Entry {
                        id: ngap_gen::ProtocolIE_ID(ngap_gen::ID_UE_RADIO_CAPABILITY_ID),
                        criticality: reject(),
                        value: Ie::Id_UERadioCapabilityID(ngap_gen::UERadioCapabilityID(
                            id.to_vec(),
                        )),
                    });
                }
                true
            }
            ngap_gen::InitiatingMessageValue::Id_HandoverResourceAllocation(req) => match id {
                Some(id) => {
                    req.protocol_i_es
                        .0
                        .push(ngap_gen::HandoverRequestProtocolIEs_Entry {
                        id: ngap_gen::ProtocolIE_ID(ngap_gen::ID_UE_RADIO_CAPABILITY_ID),
                        criticality: reject(),
                        value:
                            ngap_gen::HandoverRequestProtocolIEs_EntryValue::Id_UERadioCapabilityID(
                                ngap_gen::UERadioCapabilityID(id.to_vec()),
                            ),
                    });
                    true
                }
                None => false,
            },
            _ => false,
        },
        ngap_gen::NGAP_PDU::SuccessfulOutcome(m) => match (&mut m.value, id) {
            (ngap_gen::SuccessfulOutcomeValue::Id_PathSwitchRequest(ack), Some(id)) => {
                ack.protocol_i_es
                    .0
                    .push(ngap_gen::PathSwitchRequestAcknowledgeProtocolIEs_Entry {
                        id: ngap_gen::ProtocolIE_ID(ngap_gen::ID_UE_RADIO_CAPABILITY_ID),
                        criticality: reject(),
                        value: ngap_gen::PathSwitchRequestAcknowledgeProtocolIEs_EntryValue::Id_UERadioCapabilityID(
                            ngap_gen::UERadioCapabilityID(id.to_vec()),
                        ),
                    });
                true
            }
            _ => false,
        },
        _ => false,
    };
    if !changed {
        return pdu;
    }
    match nextgcore_ngap_gen::encode(&decoded) {
        Ok(bytes) => bytes,
        Err(e) => {
            log::error!("Failed to add UE radio capability IEs: {e:?}; sending without them");
            pdu
        }
    }
}

// ---------------------------------------------------------------------------
// Nucmf_UECapabilityManagement consumer
// ---------------------------------------------------------------------------

/// The UCMF's endpoint: NRF discovery (NFType UCMF, `nucmf-uecapabilitymanagement`),
/// then `UCMF_SBI_ADDR` / `UCMF_SBI_PORT` for a bring-up without an NRF, logged when
/// used so it cannot silently stand in for discovery.
///
/// Always the same one of several, also when an SCP could choose (#2931): the IDs, the answer
/// that there is none and the notifications are of the dictionary of one UCMF.
async fn resolve_ucmf_endpoint() -> Option<(String, u16)> {
    use nextgcore_sbi::context::{global_context, NfInstance};
    use nextgcore_sbi::selection::Among;
    let service = nextgcore_sbi::types::SbiServiceType::NucmfUecapabilitymanagement;
    let from = |instances: Vec<NfInstance>| instances.first().and_then(|i| i.endpoint_for(service));
    let ctx = global_context();
    let known = || ctx.find_nf_instances_by_service_among(service, Among::Fixed);
    if let Some(ep) = from(known().await) {
        return Some(ep);
    }
    if crate::sbi_path::amf_nrf_discover("UCMF", "nucmf-uecapabilitymanagement")
        .await
        .is_ok()
    {
        if let Some(ep) = from(known().await) {
            return Some(ep);
        }
    }
    let host = std::env::var("UCMF_SBI_ADDR").ok()?;
    let port = std::env::var("UCMF_SBI_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(7777);
    log::info!("No UCMF discoverable via the NRF; using UCMF_SBI_ADDR={host}:{port}");
    Some((host, port))
}

async fn ucmf_client() -> Result<nextgcore_sbi::client::SbiClient, String> {
    let (host, port) = resolve_ucmf_endpoint().await.ok_or_else(|| {
        "no UCMF endpoint (NRF discovery found none, UCMF_SBI_ADDR unset)".to_string()
    })?;
    Ok(crate::sbi_path::peer_client(
        nextgcore_sbi::types::NfType::Ucmf,
        &host,
        port,
    ))
}

/// The `ueRadioCapability5GS` binary part of a `DicEntryData` answer.
fn capability_5gs_part(response: &nextgcore_sbi::message::SbiResponse) -> Option<Vec<u8>> {
    let json: serde_json::Value = serde_json::from_str(response.http.content.as_deref()?).ok()?;
    let cid = json.pointer("/ueRadioCapability5GS/contentId")?.as_str()?;
    response
        .http
        .parts
        .iter()
        .find(|p| {
            p.content_id
                .as_deref()
                .map(|c| c.trim_matches(|ch| ch == '<' || ch == '>'))
                == Some(cid)
        })
        .map(|p| p.data.to_vec())
}

/// Resolve (TS 29.673 §5.2.2.2.1): the TS 38.331 UE radio capability mapped to `id`.
/// `Ok(None)` when the UCMF has no entry (404 `NO_DICTIONARY_ENTRY_FOUND` or
/// `OUT_DATED_VERSION_ID_IN_RAC_ID`), which retires the ID locally.
pub async fn ucmf_resolve(id: &[u8]) -> Result<Option<Vec<u8>>, String> {
    ucmf_resolve_at(id, creation_epoch()).await
}

/// [`ucmf_resolve`] for a caller that read the dictionary generation earlier —
/// the NGAP task reads it when it decides to ask, before the lookup is even
/// spawned, so the "did a creation notice arrive while this ran?" test covers
/// the whole life of the request rather than starting when the task happens to
/// be polled.
pub async fn ucmf_resolve_at(id: &[u8], asked_at: u64) -> Result<Option<Vec<u8>>, String> {
    let nucmf = to_nucmf(id).ok_or("an empty or over-long UE radio capability ID")?;
    let member = if is_plmn_assigned(id) {
        "plmnAssiUeRadioCapId"
    } else {
        "manAssiUeRadioCapId"
    };
    let request = nextgcore_sbi::message::SbiRequest::get(format!("{UECM_API}/dic-entries"))
        .with_param(
            "ue-radio-capa-id",
            serde_json::json!({ member: nucmf }).to_string(),
        )
        .with_param("rac-format", "5GS");
    let response = ucmf_client()
        .await?
        .send_request(request)
        .await
        .map_err(|e| format!("Resolve at the UCMF failed: {e}"))?;
    match response.status {
        200 => {
            let cap = capability_5gs_part(&response)
                .ok_or("Resolve answer carries no ueRadioCapability5GS part")?;
            // #748: `DicEntryData.typeAllocationCode` is mandatory; kept so a deletion
            // by TAC finds this ID.
            let tac = serde_json::from_str::<serde_json::Value>(
                response.http.content.as_deref().unwrap_or_default(),
            )
            .ok()
            .and_then(|j| j.get("typeAllocationCode")?.as_str().map(str::to_string));
            match tac {
                Some(tac) => cache_put_with_tac(id, &cap, &tac),
                None => cache_put(id, &cap),
            }
            Ok(Some(cap))
        }
        404 => {
            // #925 review: a PLMN-assigned ID is assigned by THIS PLMN's UCMF, so
            // "no entry" is authoritative and retires it — a UE still holding it
            // gets the deletion indication. A manufacturer-assigned one may be
            // provisioned later (TS 29.675), so its 404 is only a bounded,
            // expiring negative: it suppresses re-asking, and retires nothing.
            with_cache(|c| {
                if c.creation_epoch != asked_at {
                    log::info!(
                        "Resolve of UE radio capability ID {id:02x?} answered 404, but a \
                         dictionary-creation notification arrived while it ran; the ID is \
                         left resolvable"
                    );
                    return;
                }
                if is_plmn_assigned(id) {
                    c.retire(id);
                } else {
                    c.note_unresolved(id);
                }
            });
            Ok(None)
        }
        s => Err(format!("Resolve at the UCMF returned {s}")),
    }
}

/// Why an Assign gave no ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssignError {
    /// 403: the UCMF assigns no ID to UEs of this type (#3344). Asking again does
    /// not help.
    Refused,
    Failed(String),
}

impl From<String> for AssignError {
    fn from(why: String) -> Self {
        AssignError::Failed(why)
    }
}

impl From<&str> for AssignError {
    fn from(why: &str) -> Self {
        AssignError::Failed(why.to_string())
    }
}

impl std::fmt::Display for AssignError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AssignError::Refused => f.write_str("the UCMF refused the Assign (403)"),
            AssignError::Failed(why) => f.write_str(why),
        }
    }
}

/// Assign (TS 29.673 §5.2.2.3): the PLMN-assigned ID for this TAC and TS 38.331
/// capability, in value-octet form. Caches the mapping.
pub async fn ucmf_assign(tac: &str, capability: &[u8]) -> Result<Vec<u8>, AssignError> {
    let body = serde_json::json!({
        "typeAllocationCode": tac,
        "ueRadioCapability5GS": { "contentId": "ueRadioCapability5GS" },
    });
    let request = nextgcore_sbi::message::SbiRequest::post(format!("{UECM_API}/dic-entries"))
        .with_json_body(&body)
        .map_err(|e| format!("encoding DicEntryCreateData: {e}"))?
        .with_part(nextgcore_sbi::message::SbiPart::with_content(
            "ueRadioCapability5GS",
            CONTENT_NGAP,
            bytes::Bytes::from(capability.to_vec()),
        ));
    let response = ucmf_client()
        .await?
        .send_request(request)
        .await
        .map_err(|e| format!("Assign at the UCMF failed: {e}"))?;
    match response.status {
        200 | 201 => {}
        403 => return Err(AssignError::Refused),
        s => return Err(format!("Assign at the UCMF returned {s}").into()),
    }
    let json: serde_json::Value = response
        .http
        .content
        .as_deref()
        .and_then(|c| serde_json::from_str(c).ok())
        .ok_or("Assign answer is not JSON")?;
    let id = json
        .get("plmnAssiUeRadioCapId")
        .and_then(|v| v.as_str())
        .and_then(from_nucmf)
        .ok_or("Assign answer carries no valid plmnAssiUeRadioCapId")?;
    cache_put_with_tac(&id, capability, tac);
    Ok(id)
}

/// The token in this AMF's `ucmfNotificationUri` (#1518): one per process, since
/// the AMF subscribes once at start-up and the subscription is not persisted.
static UCMF_NOTIFY_TOKEN: std::sync::OnceLock<String> = std::sync::OnceLock::new();

fn ucmf_notify_token() -> &'static str {
    UCMF_NOTIFY_TOKEN.get_or_init(crate::sbi_path::new_callback_token)
}

/// Whether `token` is this AMF's `ucmfNotificationUri` token (#1518), compared in
/// constant time.
pub fn holds_ucmf_notify_token(token: &str) -> bool {
    nextgcore_sbi::callback_auth::token_eq(ucmf_notify_token(), token)
}

/// The callback the UCMF notifies (TS 29.673 §5.2.2.4), ending in
/// `UCMF_NOTIFY_TOKEN` (#1518). Routed by `namf_server` at
/// `POST /namf-callback/v1/ucmf-notify/{token}`.
pub fn notification_uri() -> String {
    format!(
        "{}/namf-callback/v1/ucmf-notify/{}",
        crate::sbi_path::advertised_sbi_base(),
        ucmf_notify_token()
    )
}

/// Subscribe (TS 29.673 §5.2.2.4) to the UCMF's dictionary notifications.
pub async fn ucmf_subscribe(nf_id: &str) -> Result<(), String> {
    let body = serde_json::json!({
        "ucmfNotificationUri": notification_uri(),
        "nfId": nf_id,
    });
    let response = ucmf_client()
        .await?
        .post_json(&format!("{UECM_API}/subscriptions"), &body)
        .await
        .map_err(|e| format!("Subscribe at the UCMF failed: {e}"))?;
    if response.status != 201 {
        return Err(format!(
            "Subscribe at the UCMF returned {}",
            response.status
        ));
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests;
