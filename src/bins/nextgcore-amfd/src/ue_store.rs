//! The one authoritative live-UE store for `amfd` (#341).
//!
//! # Why this module exists
//!
//! `amfd` had **two** UE stores: `NgapServer::ue_auth_state`, which the whole
//! NGAP registration path wrote and only the NGAP receive loop read, and
//! `AmfContext::{amf_ue_list, ran_ue_list, supi_hash, guti_ue_hash}`, which
//! **every Namf SBI handler read and only tests wrote**. Production reader,
//! test-only writer — so for a UE that had actually registered over NGAP,
//! `Namf_Communication_N1N2MessageTransfer`, `Namf_MT_EnableUeReachability`,
//! `Namf_MT_ProvideDomainSelectionInfo` and per-UE `Namf_EventExposure`
//! subscriptions all answered `404 CONTEXT_NOT_FOUND`. That is the defect class
//! of #325 (`upfd`, merged) and #223 (`smfd`, open), and this was the widest of
//! the three because the dead store is what the entire SBI surface resolved
//! against.
//!
//! # Why the live map moved here rather than the NGAP path publishing into the context
//!
//! Option 1 on the issue was to have the NGAP path also write the context's
//! lists. That is *two stores updated from one path*, which #325 named as the
//! worst of its options, and the duplicated object here is `AmfUe` — ~90 fields,
//! mutated at every step of authentication, security mode, registration,
//! handover and release. Divergence would not fail loudly; the Namf surface
//! would act on a stale UE (wrong keys, wrong GUTI, wrong CM state), which is
//! worse than a 404.
//!
//! # Why the resolvers DERIVE instead of being indexed
//!
//! `supi_hash` and `guti_ue_hash` are gone. [`UeStore::find_by_supi`] and
//! [`UeStore::find_by_guti`] scan the one map instead. An index maintained
//! beside a collection that can disagree with it is the exact shape this tree
//! keeps finding broken — #325, #365 and #363's own root cause — and deriving
//! makes divergence impossible by construction rather than by discipline. The
//! cost is O(n) per Namf request, against O(1) with an index that can lie; the
//! scan runs per *SBI request*, not per NGAP message, and `max_num_of_ue` bounds
//! n.
//!
//! The two sets kept beside the map are the ids of UEs that have not authenticated and of
//! those with an unauthenticated emergency registration, oldest first: they are asked for on
//! every new connection, and most often when somebody opens many. They live under the same
//! lock, and every method that writes a record updates them, so they cannot disagree with
//! the map either.
//!
//! # The hazard this API is shaped to prevent
//!
//! The store lives behind a `std::sync::RwLock` whose guard is **not `Send`**, so
//! holding one across an `.await` fails to compile — a good failure mode, and
//! clippy's `await_holding_lock` catches the rest. What does **not** fail to
//! compile is a closure that re-enters the store while a guard is held: that
//! deadlocks at runtime. So every accessor here takes the lock, does its work,
//! and releases it before returning. **None of them takes a callback**, which is
//! what makes re-entrancy unexpressible rather than merely discouraged: there is
//! no lexical region in a caller during which a guard is live.
//!
//! The price is that a mutation is `with_ue`-style read-modify-write on a clone
//! rather than a `&mut` borrow. [`UeStore::update`] exists for that, and
//! `snapshot_ids` exists so the timer sweeps can iterate *without* holding the
//! lock across the per-UE work they do — the loop shape that would otherwise
//! deadlock.

use std::collections::{BTreeSet, HashMap};
use std::sync::RwLock;

use crate::context::{AmfUe, Guti5gs};

/// The live per-UE NAS/registration state, keyed by AMF-UE-NGAP-ID.
///
/// Generic over the per-UE record so `ngap_path`'s `UeNasContext` — which holds
/// types private to that module (`NasRetx`, `Reachability`, `GmmFsm`) — can live
/// in the context without those types becoming part of the context's public
/// surface. The store needs exactly two things of a record: that it can be
/// cloned out, and that the UE identity can be read back off it for the derived
/// resolvers.
#[derive(Debug, Default)]
pub struct UeStore<T> {
    records: RwLock<Records<T>>,
}

#[derive(Debug, Default)]
struct Records<T> {
    ues: HashMap<u64, T>,
    /// The ids of the records for which [`UeIdentity::is_unauthenticated`] holds.
    unauthenticated: BTreeSet<u64>,
    /// And those for which [`UeIdentity::is_unauthenticated_emergency`] does.
    unauthenticated_emergency: BTreeSet<u64>,
    /// And those of the UEs that are registered. A provisional record is none of them: it
    /// stands for a UE that has another record.
    registered: BTreeSet<u64>,
}

impl<T: UeIdentity> Records<T> {
    /// Bring the sets up to date with the record of `id`, just written or removed.
    fn track(&mut self, id: u64) {
        let ue = self.ues.get(&id);
        for (belongs, set) in [
            (
                ue.is_some_and(T::is_unauthenticated),
                &mut self.unauthenticated,
            ),
            (
                ue.is_some_and(T::is_unauthenticated_emergency),
                &mut self.unauthenticated_emergency,
            ),
            (
                ue.is_some_and(|ue| ue.is_registered() && !ue.is_provisional()),
                &mut self.registered,
            ),
        ] {
            if belongs {
                set.insert(id);
            } else {
                set.remove(&id);
            }
        }
    }
}

/// What the derived resolvers need to read off a record.
///
/// A trait rather than closures passed at each call, so a record type cannot be
/// stored with one notion of its SUPI and looked up by another.
pub trait UeIdentity {
    /// The UE's full AMF context, which carries SUPI and GUTI.
    fn amf_ue(&self) -> &AmfUe;
    /// The same, to write.
    fn amf_ue_mut(&mut self) -> &mut AmfUe;
    /// #2370 review R2 B1: a record that carries a UE's identity without being that UE
    /// yet (a provisional copy made for an authentication). The identity resolvers
    /// below skip it.
    fn is_provisional(&self) -> bool {
        false
    }
    /// The UE is registered with this record.
    fn is_registered(&self) -> bool {
        false
    }
    /// A record of a UE that has proved nothing yet, of which only so many are held.
    fn is_unauthenticated(&self) -> bool {
        false
    }
    /// The same for emergency services, counted apart.
    fn is_unauthenticated_emergency(&self) -> bool {
        false
    }
}

impl<T: Clone + UeIdentity> UeStore<T> {
    /// An empty store.
    pub fn new() -> Self {
        Self {
            records: RwLock::new(Records {
                ues: HashMap::new(),
                unauthenticated: BTreeSet::new(),
                unauthenticated_emergency: BTreeSet::new(),
                registered: BTreeSet::new(),
            }),
        }
    }

    /// Insert or replace the record for `amf_ue_ngap_id`, returning the previous
    /// one if there was one.
    ///
    /// A poisoned lock is recovered from rather than propagated: a panic in one
    /// UE's handling must not make the AMF unable to serve any other UE, and the
    /// map's invariant is per-key. Same posture as #363 took for the context.
    pub fn insert(&self, amf_ue_ngap_id: u64, ue: T) -> Option<T> {
        let mut guard = self.write();
        let previous = guard.ues.insert(amf_ue_ngap_id, ue);
        guard.track(amf_ue_ngap_id);
        previous
    }

    /// Replace the record of `old` by the one `f` makes of it, under the id `new`. One lock,
    /// so that nobody sees both records or neither, and no write to the old one is lost.
    /// Nothing changes when there is no record of `old` or `f` makes none.
    pub fn move_to(&self, old: u64, new: u64, f: impl FnOnce(&T) -> Option<T>) -> bool {
        let mut guard = self.write();
        let Some(ue) = guard.ues.get(&old).and_then(f) else {
            return false;
        };
        guard.ues.remove(&old);
        guard.ues.insert(new, ue);
        guard.track(old);
        guard.track(new);
        true
    }

    /// Remove and return the record for `amf_ue_ngap_id`.
    pub fn remove(&self, amf_ue_ngap_id: u64) -> Option<T> {
        let mut guard = self.write();
        let removed = guard.ues.remove(&amf_ue_ngap_id);
        guard.track(amf_ue_ngap_id);
        removed
    }

    /// A clone of the record for `amf_ue_ngap_id`.
    ///
    /// Returns a clone rather than a guard on purpose: a guard handed to a caller
    /// is a guard whose lifetime the caller controls, and the callers here are
    /// `async fn`s that would then hold it across an `.await`.
    pub fn get(&self, amf_ue_ngap_id: u64) -> Option<T> {
        self.read().ues.get(&amf_ue_ngap_id).cloned()
    }

    /// What `f` reads from the record for `amf_ue_ngap_id`, without a clone of it. Like the
    /// one of [`Self::with_mut`], `f` must not use the store.
    pub fn with<R>(&self, amf_ue_ngap_id: u64, f: impl FnOnce(&T) -> R) -> Option<R> {
        self.read().ues.get(&amf_ue_ngap_id).map(f)
    }

    /// Whether a record exists for `amf_ue_ngap_id`.
    pub fn contains(&self, amf_ue_ngap_id: u64) -> bool {
        self.read().ues.contains_key(&amf_ue_ngap_id)
    }

    /// Apply `f` to the record for `amf_ue_ngap_id` in place, returning its
    /// result, or `None` if there is no such record.
    ///
    /// `f` runs **while the write lock is held**, so it must not touch the store
    /// again and must not block. It is `FnOnce(&mut T) -> R` rather than an async
    /// closure precisely so it cannot `.await`: use this for field updates, and
    /// [`UeStore::get`] plus [`UeStore::update`] when the work between reading
    /// and writing needs to `.await`.
    ///
    /// Never take the UE list inside a store closure: `AmfContext::amf_ue_with_mut` holds
    /// the list while it takes the store, so the other order can deadlock.
    pub fn with_mut<R>(&self, amf_ue_ngap_id: u64, f: impl FnOnce(&mut T) -> R) -> Option<R> {
        let mut guard = self.write();
        let result = guard.ues.get_mut(&amf_ue_ngap_id).map(f);
        guard.track(amf_ue_ngap_id);
        result
    }

    /// Replace an existing record, returning whether one was there to replace.
    ///
    /// The read-modify-write partner of [`UeStore::get`]. Note the semantics that
    /// follow: a mutation between the `get` and the `update` is overwritten. The
    /// NGAP task is NOT the record's only writer: the Namf SBI handlers write it
    /// too, through [`UeStore::with_mut`] (a PCF termination, an EBI assignment,
    /// `AmfContext::amf_ue_update`), on other tasks and at any time. So never hold
    /// a clone across an `.await` and write it back: a callback applied in between,
    /// and already answered, would be lost (#1774). Write the fields a procedure
    /// owns with `with_mut`, or put the record back before the `.await` and take
    /// it again after.
    pub fn update(&self, amf_ue_ngap_id: u64, ue: T) -> bool {
        let mut guard = self.write();
        if let std::collections::hash_map::Entry::Occupied(mut e) = guard.ues.entry(amf_ue_ngap_id)
        {
            e.insert(ue);
            guard.track(amf_ue_ngap_id);
            true
        } else {
            false
        }
    }

    /// End the UDM registration this AMF made for `amf_ue_ngap_id`: its deregistration
    /// callback token goes. The record as it was, and whether no other record of the
    /// subscriber holds such a registration, so that the one at the UDM is to be ended.
    /// `None` when the record holds none.
    ///
    /// Both under one lock: of two records of a subscriber that end at the same time,
    /// exactly one is the last.
    pub fn end_udm_registration(&self, amf_ue_ngap_id: u64) -> Option<(T, bool)> {
        let mut guard = self.write();
        let ue = guard
            .ues
            .get_mut(&amf_ue_ngap_id)
            .filter(|ue| !ue.is_provisional() && ue.amf_ue().uecm_dereg_token.is_some())?;
        let before = ue.clone();
        ue.amf_ue_mut().uecm_dereg_token = None;
        ue.amf_ue_mut().uecm_guami = None;
        let supi = &before.amf_ue().supi;
        let last = !guard.ues.values().any(|ue| {
            !ue.is_provisional()
                && ue.amf_ue().uecm_dereg_token.is_some()
                && ue.amf_ue().supi == *supi
        });
        Some((before, last))
    }

    /// Every AMF-UE-NGAP-ID currently in the store.
    ///
    /// **This is how you iterate.** The timer sweeps need to visit each UE and do
    /// per-UE work that sends NGAP PDUs and therefore `.await`s; iterating the map
    /// directly would either hold the guard across those awaits (which does not
    /// compile, since the guard is not `Send`) or re-enter the store from inside
    /// the loop (which deadlocks and does NOT fail to compile). Collecting the
    /// keys first releases the lock before any of that work begins.
    ///
    /// Sorted, so a sweep's order is deterministic: `HashMap` iteration order
    /// would otherwise make the order in which UEs are serviced observable to a
    /// test and different run to run.
    pub fn snapshot_ids(&self) -> Vec<u64> {
        let mut ids: Vec<u64> = self.read().ues.keys().copied().collect();
        ids.sort_unstable();
        ids
    }

    /// Every (id, record) pair, cloned. A record holds a UE's keys and subscription data, so
    /// this is for the few that need all of every record; [`UeStore::ids_matching`],
    /// [`UeStore::find_matching`] and [`UeStore::read_matching`] clone no other.
    ///
    /// Sorted by id for the same determinism reason as [`UeStore::snapshot_ids`].
    pub fn snapshot(&self) -> Vec<(u64, T)> {
        let mut all: Vec<(u64, T)> = self
            .read()
            .ues
            .iter()
            .map(|(id, ue)| (*id, ue.clone()))
            .collect();
        all.sort_unstable_by_key(|(id, _)| *id);
        all
    }

    /// The ids of the records that satisfy `pred`, sorted; no record is cloned. `pred` runs
    /// as in [`UeStore::count_matching`].
    pub fn ids_matching(&self, pred: impl Fn(&T) -> bool) -> Vec<u64> {
        let mut ids: Vec<u64> = self
            .read()
            .ues
            .iter()
            .filter(|(_, ue)| pred(ue))
            .map(|(id, _)| *id)
            .collect();
        ids.sort_unstable();
        ids
    }

    /// The first record by id that satisfies `pred`, the only one cloned. `pred` runs as in
    /// [`UeStore::count_matching`].
    pub fn find_matching(&self, pred: impl Fn(&T) -> bool) -> Option<(u64, T)> {
        self.read()
            .ues
            .iter()
            .filter(|(_, ue)| pred(ue))
            .min_by_key(|(id, _)| **id)
            .map(|(id, ue)| (*id, ue.clone()))
    }

    /// What `read` takes from the records for which it returns something, sorted by id; no
    /// record is cloned. `read` runs as the predicate of [`UeStore::count_matching`] does.
    pub fn read_matching<R>(&self, read: impl Fn(&T) -> Option<R>) -> Vec<(u64, R)> {
        let mut all: Vec<(u64, R)> = self
            .read()
            .ues
            .iter()
            .filter_map(|(id, ue)| read(ue).map(|r| (*id, r)))
            .collect();
        all.sort_unstable_by_key(|(id, _)| *id);
        all
    }

    /// How many records satisfy `pred` (#1334: the UE census `/metrics` reports).
    ///
    /// `pred` runs **while the read lock is held**, like [`UeStore::with_mut`]'s
    /// closure: it must only read the record, never touch the store.
    pub fn count_matching(&self, pred: impl Fn(&T) -> bool) -> usize {
        self.read().ues.values().filter(|ue| pred(ue)).count()
    }

    /// How many UEs that have not authenticated are held.
    pub fn unauthenticated_len(&self) -> usize {
        self.read().unauthenticated.len()
    }

    /// The oldest UE that has not authenticated, `except` apart. AMF UE NGAP IDs are given
    /// out in order and never again, so the lowest is the oldest.
    pub fn oldest_unauthenticated(&self, except: u64) -> Option<u64> {
        let guard = self.read();
        let oldest = guard.unauthenticated.iter().find(|id| **id != except);
        oldest.copied()
    }

    /// How many UEs registered, or registering, for emergency services unauthenticated.
    pub fn unauthenticated_emergency_len(&self) -> usize {
        self.read().unauthenticated_emergency.len()
    }

    /// Their ids, the oldest first.
    pub fn unauthenticated_emergency_ids(&self) -> Vec<u64> {
        let guard = self.read();
        guard.unauthenticated_emergency.iter().copied().collect()
    }

    /// How many UEs are registered, without a look at each record (#3864).
    pub fn registered_len(&self) -> usize {
        self.read().registered.len()
    }

    /// How many UEs are live.
    pub fn len(&self) -> usize {
        self.read().ues.len()
    }

    /// Whether the store is empty.
    pub fn is_empty(&self) -> bool {
        self.read().ues.is_empty()
    }

    /// Drop every record. Used by `amf_context_final` and by test setup.
    pub fn clear(&self) {
        let mut guard = self.write();
        guard.ues.clear();
        guard.unauthenticated.clear();
        guard.unauthenticated_emergency.clear();
        guard.registered.clear();
    }

    /// Remove every record for which `pred` returns false, returning the ids
    /// removed.
    ///
    /// The ids are returned rather than the records because the callers
    /// (NG Reset, gNB teardown) then have per-UE `.await` work to do, and the
    /// lock must be gone by then.
    pub fn retain_ids(&self, pred: impl Fn(&T) -> bool) -> Vec<u64> {
        let mut guard = self.write();
        let dropped: Vec<u64> = guard
            .ues
            .iter()
            .filter(|(_, ue)| !pred(ue))
            .map(|(id, _)| *id)
            .collect();
        for id in &dropped {
            guard.ues.remove(id);
            guard.track(*id);
        }
        dropped
    }

    // ========================================================================
    // Derived resolvers (#341): no index, so no index can disagree with the map
    // ========================================================================

    /// The AMF-UE-NGAP-ID and record of the UE with this SUPI.
    ///
    /// Derived by scanning, which is the whole point — see the module docs. While a
    /// registration runs the subscriber can have two records: the one it is registered
    /// with is given then, and of two such the later one (#3753).
    pub fn find_by_supi(&self, supi: &str) -> Option<(u64, T)> {
        self.read()
            .ues
            .iter()
            .filter(|(_, ue)| !ue.is_provisional() && ue.amf_ue().supi.as_deref() == Some(supi))
            .max_by_key(|(id, ue)| (ue.is_registered(), **id))
            .map(|(id, ue)| (*id, ue.clone()))
    }

    /// Every record with this SUPI, sorted by id.
    ///
    /// For the one place that has to find the ties [`UeStore::find_by_supi`] cannot
    /// see (#774): while an initial registration is being authenticated, the
    /// subscriber's earlier context can still be held under another id.
    pub fn find_all_by_supi(&self, supi: &str) -> Vec<(u64, T)> {
        let mut all: Vec<(u64, T)> = self
            .read()
            .ues
            .iter()
            .filter(|(_, ue)| !ue.is_provisional() && ue.amf_ue().supi.as_deref() == Some(supi))
            .map(|(id, ue)| (*id, ue.clone()))
            .collect();
        all.sort_unstable_by_key(|(id, _)| *id);
        all
    }

    /// The AMF-UE-NGAP-ID and record of the UE holding this 5G-GUTI.
    pub fn find_by_guti(&self, guti: &Guti5gs) -> Option<(u64, T)> {
        self.read()
            .ues
            .iter()
            .find(|(_, ue)| !ue.is_provisional() && &ue.amf_ue().current_guti == guti)
            .map(|(id, ue)| (*id, ue.clone()))
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, Records<T>> {
        self.records.read().unwrap_or_else(|e| e.into_inner())
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, Records<T>> {
        self.records.write().unwrap_or_else(|e| e.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal record, so these tests exercise the STORE and not `UeNasContext`.
    #[derive(Debug, Clone)]
    struct TestUe {
        amf_ue: AmfUe,
        ran_ue_ngap_id: u32,
        registered: bool,
        provisional: bool,
    }

    impl UeIdentity for TestUe {
        fn amf_ue(&self) -> &AmfUe {
            &self.amf_ue
        }
        fn amf_ue_mut(&mut self) -> &mut AmfUe {
            &mut self.amf_ue
        }
        fn is_provisional(&self) -> bool {
            self.provisional
        }
        fn is_registered(&self) -> bool {
            self.registered
        }
        fn is_unauthenticated(&self) -> bool {
            self.amf_ue.supi.is_none()
        }
        fn is_unauthenticated_emergency(&self) -> bool {
            self.amf_ue.supi.is_none()
        }
    }

    fn ue(id: u64, supi: Option<&str>) -> TestUe {
        let mut amf_ue = AmfUe::new(id, id);
        amf_ue.supi = supi.map(str::to_string);
        TestUe {
            amf_ue,
            ran_ue_ngap_id: id as u32,
            registered: false,
            provisional: false,
        }
    }

    /// Every method that writes a record keeps the set of unauthenticated UEs right.
    #[test]
    fn the_unauthenticated_ues_follow_every_write() {
        let store = UeStore::new();
        let held = |expected: &[u64]| {
            assert_eq!(store.unauthenticated_len(), expected.len(), "{expected:?}");
            assert_eq!(store.oldest_unauthenticated(0), expected.first().copied());
            assert_eq!(store.unauthenticated_emergency_len(), expected.len());
            assert_eq!(store.unauthenticated_emergency_ids(), expected);
        };
        for id in [5, 3, 9, 7] {
            store.insert(id, ue(id, None));
        }
        store.insert(1, ue(1, Some("imsi-001010000000001")));
        held(&[3, 5, 7, 9]);
        assert_eq!(store.oldest_unauthenticated(3), Some(5), "3 is excepted");
        store.with_mut(3, |u| u.amf_ue.supi = Some("imsi-001010000000003".into()));
        held(&[5, 7, 9]);
        store.with_mut(1, |u| u.amf_ue.supi = None);
        held(&[1, 5, 7, 9]);
        assert!(store.update(1, ue(1, Some("imsi-001010000000001"))));
        held(&[5, 7, 9]);
        store.insert(5, ue(5, Some("imsi-001010000000005")));
        held(&[7, 9]);
        store.remove(7);
        held(&[9]);
        store.insert(11, ue(11, None));
        store.retain_ids(|u| u.ran_ue_ngap_id != 9);
        held(&[11]);
        store.clear();
        held(&[]);
    }

    /// #3864: every method that writes a record keeps the number of registered UEs right.
    #[test]
    fn the_registered_ues_follow_every_write() {
        let store = UeStore::<TestUe>::new();
        let held = |expected: usize, what: &str| {
            assert_eq!(store.registered_len(), expected, "{what}");
            let counted = store.count_matching(|u| u.registered && !u.provisional);
            assert_eq!(counted, expected, "{what}");
        };
        let registered = |id| TestUe {
            registered: true,
            ..ue(id, Some("imsi-001010000000001"))
        };
        for id in 1..=4 {
            store.insert(id, ue(id, None));
        }
        held(0, "none has registered");
        for id in 1..=3 {
            store.with_mut(id, |u| u.registered = true);
        }
        held(3, "registered");
        store.with_mut(1, |u| u.ran_ue_ngap_id = 100);
        store.insert(1, registered(1));
        held(3, "written again");
        store.insert(5, registered(5));
        held(4, "inserted registered");
        store.with_mut(1, |u| u.registered = false);
        held(3, "deregistered");
        assert!(store.update(1, registered(1)));
        held(4, "updated");
        assert!(store.update(1, ue(1, None)));
        held(3, "updated to an unregistered one");
        assert!(!store.update(50, registered(50)));
        held(3, "no record to update");

        assert!(store.move_to(2, 20, |u| Some(u.clone())));
        held(3, "moved");
        assert!(store.move_to(20, 3, |u| Some(u.clone())));
        held(2, "moved onto another registered one");
        assert!(!store.move_to(3, 30, |_| None));
        held(2, "not moved");
        assert!(store.move_to(5, 6, |u| Some(TestUe {
            registered: false,
            ..u.clone()
        })));
        held(1, "moved and not registered any more");

        store.insert(
            7,
            TestUe {
                provisional: true,
                ..registered(7)
            },
        );
        held(1, "a provisional copy is no second UE");
        store.with_mut(7, |u| u.provisional = false);
        held(2, "it is the UE now");
        store.with_mut(7, |u| u.amf_ue.uecm_dereg_token = Some("t".into()));
        assert!(store.end_udm_registration(7).is_some());
        held(2, "the registration at the UDM has ended");

        store.remove(7);
        store.remove(7);
        held(1, "removed, once");
        store.insert(8, registered(8));
        store.retain_ids(|u| u.ran_ue_ngap_id != 8);
        held(1, "dropped");
        store.clear();
        held(0, "cleared");
    }

    /// The defect #341 is about, as a store-level property: what the NGAP path
    /// inserts is what a SUPI lookup finds. Before this there were two maps and
    /// the answer was `None`.
    #[test]
    fn a_ue_inserted_by_id_is_findable_by_its_supi() {
        let store = UeStore::new();
        store.insert(7, ue(7, Some("imsi-001010000000001")));

        let (id, found) = store
            .find_by_supi("imsi-001010000000001")
            .expect("the inserted UE must be findable by SUPI");
        assert_eq!(id, 7, "and it must be the same AMF-UE-NGAP-ID");
        assert_eq!(found.amf_ue().supi.as_deref(), Some("imsi-001010000000001"));
    }

    /// A UE with no SUPI yet (pre-authentication) must not be found by a SUPI
    /// lookup, and must not make the scan mis-resolve a different UE. The
    /// `Option<String>` comparison is the part that could go wrong: a `None`
    /// SUPI matching a `None` query would hand out an arbitrary UE.
    #[test]
    fn a_ue_without_a_supi_is_not_resolvable() {
        let store = UeStore::new();
        store.insert(1, ue(1, None));
        store.insert(2, ue(2, Some("imsi-001010000000002")));

        assert!(store.find_by_supi("imsi-001010000000001").is_none());
        assert_eq!(
            store.find_by_supi("imsi-001010000000002").map(|(id, _)| id),
            Some(2),
            "the SUPI-less sibling must not shadow the one that has one"
        );
    }

    /// The derived GUTI resolver, which is what #69's criteria 1 and 2 need.
    #[test]
    fn a_ue_is_findable_by_its_guti() {
        let store = UeStore::new();
        let mut a = ue(1, Some("imsi-001010000000001"));
        a.amf_ue.current_guti.tmsi = 0xAAAA;
        let mut b = ue(2, Some("imsi-001010000000002"));
        b.amf_ue.current_guti.tmsi = 0xBBBB;
        let target = a.amf_ue.current_guti.clone();
        store.insert(1, a);
        store.insert(2, b);

        assert_eq!(
            store.find_by_guti(&target).map(|(id, _)| id),
            Some(1),
            "the GUTI must resolve to the UE that holds it, not merely to some UE"
        );
    }

    /// Re-keying is the operation an INDEX would get wrong: the old value must
    /// stop resolving, and there must be no stale entry pointing at this UE. With
    /// a derived resolver this holds by construction, which is the property the
    /// test pins.
    #[test]
    fn updating_a_supi_retires_the_old_one_with_no_stale_index() {
        let store = UeStore::new();
        store.insert(3, ue(3, Some("imsi-old")));

        store
            .with_mut(3, |u| {
                u.amf_ue.supi = Some("imsi-new".to_string());
            })
            .expect("the UE is present");

        assert!(
            store.find_by_supi("imsi-old").is_none(),
            "the old SUPI must no longer resolve; an index left behind is exactly \
             the divergence this design removes"
        );
        assert_eq!(store.find_by_supi("imsi-new").map(|(id, _)| id), Some(3));
    }

    /// Removal must clear every resolver at once, again by construction.
    #[test]
    fn removing_a_ue_clears_every_resolver() {
        let store = UeStore::new();
        let u = ue(4, Some("imsi-001010000000004"));
        let guti = u.amf_ue.current_guti.clone();
        store.insert(4, u);

        assert!(store.remove(4).is_some());
        assert!(store.find_by_supi("imsi-001010000000004").is_none());
        assert!(store.find_by_guti(&guti).is_none());
        assert!(store.get(4).is_none());
        assert!(store.is_empty());
    }

    /// Of a subscriber's records that end their UDM registration at the same time, exactly
    /// one is the last, and each ends it once.
    #[test]
    fn one_record_is_the_last_to_end_a_udm_registration() {
        let supi = "imsi-001010000000001";
        for round in 0..500 {
            let store = UeStore::new();
            for id in 1..=2 {
                let mut ue = ue(id, Some(supi));
                ue.amf_ue.uecm_dereg_token = Some(format!("token-{id}"));
                store.insert(id, ue);
            }
            store.insert(3, ue(3, Some(supi)));
            let start = std::sync::Barrier::new(2);
            let last: Vec<bool> = std::thread::scope(|scope| {
                let ends = [1, 2].map(|id| {
                    let (store, start) = (&store, &start);
                    scope.spawn(move || {
                        start.wait();
                        store.end_udm_registration(id).expect("registered").1
                    })
                });
                ends.into_iter().map(|t| t.join().expect("ends")).collect()
            });
            assert_eq!(
                last.iter().filter(|l| **l).count(),
                1,
                "round {round}: {last:?}"
            );
            for id in 1..=3 {
                assert!(store.end_udm_registration(id).is_none(), "{id}");
            }
        }
    }

    /// `update` must not resurrect a UE that has been released. Insert-on-absent
    /// would recreate a context the release path deliberately destroyed.
    #[test]
    fn update_does_not_resurrect_a_removed_ue() {
        let store = UeStore::new();
        assert!(
            !store.update(9, ue(9, Some("imsi-gone"))),
            "update must report that there was nothing to update"
        );
        assert!(
            store.get(9).is_none(),
            "and must not have inserted the record"
        );
    }

    /// The iteration order the sweeps depend on. Unsorted `HashMap` order would
    /// make the order in which UEs are serviced vary run to run.
    #[test]
    fn snapshots_are_ordered_by_id() {
        let store = UeStore::new();
        for id in [5_u64, 1, 9, 3] {
            store.insert(id, ue(id, None));
        }
        assert_eq!(store.snapshot_ids(), vec![1, 3, 5, 9]);
        assert_eq!(
            store
                .snapshot()
                .into_iter()
                .map(|(id, _)| id)
                .collect::<Vec<_>>(),
            vec![1, 3, 5, 9]
        );
    }

    /// Of several records that match, the one with the lowest id; and what `read_matching`
    /// takes comes in the order of the ids.
    #[test]
    fn the_scans_answer_in_the_order_of_the_ids() {
        let store = UeStore::new();
        for id in [5_u64, 1, 9, 3] {
            store.insert(id, ue(id, None));
        }
        let over_two = |u: &TestUe| u.ran_ue_ngap_id > 2;
        assert_eq!(store.find_matching(over_two).map(|(id, _)| id), Some(3));
        assert!(store.find_matching(|u| u.ran_ue_ngap_id > 9).is_none());
        assert_eq!(store.ids_matching(over_two), vec![3, 5, 9]);
        assert_eq!(
            store.read_matching(|u| over_two(u).then_some(u.ran_ue_ngap_id * 2)),
            vec![(3, 6), (5, 10), (9, 18)]
        );
    }

    /// `retain_ids` reports what it dropped, because the caller has `.await` work
    /// to do per dropped UE and cannot be holding the lock by then.
    #[test]
    fn retain_ids_returns_the_ids_it_dropped() {
        let store = UeStore::new();
        store.insert(1, ue(1, Some("keep")));
        store.insert(2, ue(2, Some("drop")));
        store.insert(3, ue(3, Some("drop")));

        let dropped = store.retain_ids(|u| u.amf_ue().supi.as_deref() == Some("keep"));
        let mut dropped = dropped;
        dropped.sort_unstable();
        assert_eq!(dropped, vec![2, 3]);
        assert_eq!(store.len(), 1);
        assert!(store.get(1).is_some());
    }

    /// A poisoned lock must not take the AMF down: the map's invariant is
    /// per-key, so a panic while handling one UE must leave every other UE
    /// serviceable. Same posture #363 took for the context itself.
    #[test]
    fn a_poisoned_lock_is_recovered_from() {
        let store = std::sync::Arc::new(UeStore::new());
        store.insert(1, ue(1, Some("imsi-survivor")));

        let poisoner = std::sync::Arc::clone(&store);
        let _ = std::thread::spawn(move || {
            let _guard = poisoner.write();
            panic!("poison the lock");
        })
        .join();

        assert_eq!(
            store.find_by_supi("imsi-survivor").map(|(id, _)| id),
            Some(1),
            "the store must still answer after a writer panicked"
        );
        store.insert(2, ue(2, None));
        assert_eq!(store.len(), 2, "and must still accept writes");
    }
}
