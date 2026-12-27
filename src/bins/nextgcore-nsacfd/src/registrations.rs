//! The registration lists of a slice: the UEs and the PDU sessions, with their counts
//! (TS 29.536 §5.2.2.2.2, §5.2.2.4.2).

use crate::context::{AccessSet, AccessType};
use std::collections::HashMap;

/// An entry of a registration list.
pub trait Registration: Default {
    /// The access types it is registered on. An entry without one is no entry.
    fn accesses(&self) -> AccessSet;
}

/// A registration list. The counts per access type are kept with it, so that an admission
/// takes the same time in a full slice as in an empty one (#3006).
#[derive(Debug)]
pub struct Members<T> {
    map: HashMap<String, T>,
    on_3gpp: u64,
    on_non_3gpp: u64,
}

impl<T> Default for Members<T> {
    fn default() -> Self {
        Self {
            map: HashMap::new(),
            on_3gpp: 0,
            on_non_3gpp: 0,
        }
    }
}

impl<T: Clone> Clone for Members<T> {
    fn clone(&self) -> Self {
        count_walk();
        Self {
            map: self.map.clone(),
            on_3gpp: self.on_3gpp,
            on_non_3gpp: self.on_non_3gpp,
        }
    }
}

impl<T: Registration> Members<T> {
    pub fn len(&self) -> u64 {
        self.map.len() as u64
    }

    /// How many are registered on `access`.
    pub fn on(&self, access: AccessType) -> u64 {
        match access {
            AccessType::ThreeGpp => self.on_3gpp,
            AccessType::NonThreeGpp => self.on_non_3gpp,
        }
    }

    pub fn get(&self, key: &str) -> Option<&T> {
        self.map.get(key)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&String, &T)> {
        count_walk();
        self.map.iter()
    }

    /// Change the entry of `key`, made if there is none. It goes when it has no access type
    /// left.
    pub fn change<R>(&mut self, key: &str, change: impl FnOnce(&mut T) -> R) -> R {
        let entry = self.map.entry(key.to_string()).or_default();
        let before = entry.accesses();
        let result = change(entry);
        let after = entry.accesses();
        if after.is_empty() {
            self.map.remove(key);
        }
        for (access, count) in [
            (AccessType::ThreeGpp, &mut self.on_3gpp),
            (AccessType::NonThreeGpp, &mut self.on_non_3gpp),
        ] {
            *count += u64::from(after.contains(access));
            *count -= u64::from(before.contains(access));
        }
        result
    }

    /// [`Self::change`] of every entry.
    pub fn change_all(&mut self, mut change: impl FnMut(&mut T)) {
        for (key, mut entry) in std::mem::take(self).map {
            change(&mut entry);
            self.change(&key, |new| *new = entry);
        }
    }

    pub fn into_entries(self) -> impl Iterator<Item = (String, T)> {
        self.map.into_iter()
    }
}

#[cfg(test)]
thread_local! {
    /// How often this thread went through all entries of a list.
    pub static WALKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn count_walk() {
    #[cfg(test)]
    WALKS.with(|walks| walks.set(walks.get() + 1));
}

/// The requester of an entry from a state file or request that did not name it.
pub const UNKNOWN_NF: &str = "";

/// The entries of one UE in the registration list, one per requester NF (#2995,
/// TS 29.536 §5.2.2.2.2). At an AMF change the UE is registered by the new AMF
/// before the old one takes it out; it counts once, and until its last entry goes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UeEntries(Vec<(String, AccessSet)>);

impl Registration for UeEntries {
    fn accesses(&self) -> AccessSet {
        let mut all = AccessSet::empty();
        self.0.iter().for_each(|(_, set)| all.insert_all(*set));
        all
    }
}

impl UeEntries {
    pub fn new(entries: Vec<(String, AccessSet)>) -> Self {
        Self(entries)
    }

    pub fn iter(&self) -> impl Iterator<Item = &(String, AccessSet)> {
        self.0.iter()
    }

    /// The entry of `nf_id`, made if it has none. An entry of an unknown NF becomes
    /// that of the first NF that asks.
    pub fn entry(&mut self, nf_id: &str) -> &mut AccessSet {
        let own = self.0.iter().position(|(nf, _)| nf == nf_id);
        let index = own.or_else(|| self.0.iter().position(|(nf, _)| nf == UNKNOWN_NF));
        let index = index.unwrap_or_else(|| {
            self.0.push((nf_id.to_string(), AccessSet::empty()));
            self.0.len() - 1
        });
        let (nf, set) = &mut self.0[index];
        *nf = nf_id.to_string();
        set
    }

    /// The entry a DECREASE of `nf_id` is about: "If there are two or more UE
    /// registration entries associated with the UE ID, the NSACF shall only remove
    /// the entry associated with the requester NF", and a single one is removed
    /// whoever asks.
    pub fn entry_to_release(&mut self, nf_id: &str) -> Option<&mut AccessSet> {
        let single = self.0.len() == 1;
        self.0
            .iter_mut()
            .find(|(nf, _)| single || nf == nf_id)
            .map(|(_, set)| set)
    }

    /// The entry of `nf_id`, and of no other NF.
    pub fn entry_of(&mut self, nf_id: &str) -> Option<&mut AccessSet> {
        let own = self.0.iter_mut().find(|(nf, _)| nf == nf_id);
        own.map(|(_, set)| set)
    }

    /// Keep only `counted` access types.
    pub fn restrict(&mut self, counted: AccessSet) {
        for (_, set) in &mut self.0 {
            *set = set.intersection(counted);
        }
        self.prune();
    }

    /// Drop the entries without an access type.
    pub fn prune(&mut self) {
        self.0.retain(|(_, set)| !set.is_empty());
    }
}

/// The most SMFs that a [`PduSession`] remembers as replaced.
pub const MAX_REPLACED: usize = 4;

/// The entry of one PDU session. There is one per SUPI and PDU session ID, as TS 29.536
/// §5.2.2.4.2 says, and it counts once.
///
/// #3441: when the UE sets the session up again at another SMF, that one sends INCREASE while
/// the entry of the old session is still there, and the old SMF sends DECREASE after it. The
/// clause has no rule for that. Here the SMF of the last INCREASE owns the entry, and a
/// DECREASE of one that it replaced takes nothing out. The old SMF needs no entry of its own,
/// which would stay for ever if its DECREASE never came.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PduSession {
    /// The access types of its legs (#2997).
    legs: AccessSet,
    /// The `nfId` of the last INCREASE that had one.
    owner: String,
    /// The SMFs before, oldest first, with the legs they have not released yet.
    replaced: Vec<(String, AccessSet)>,
}

impl Registration for PduSession {
    fn accesses(&self) -> AccessSet {
        self.legs
    }
}

impl PduSession {
    pub fn new(legs: AccessSet, owner: &str, replaced: Vec<(String, AccessSet)>) -> Self {
        Self {
            legs,
            owner: owner.to_string(),
            replaced,
        }
    }

    pub fn owner(&self) -> &str {
        &self.owner
    }

    pub fn replaced(&self) -> &[(String, AccessSet)] {
        &self.replaced
    }

    fn is_replaced(&self, nf_id: &str) -> bool {
        self.replaced.iter().any(|(nf, _)| nf == nf_id)
    }

    /// INCREASE by `nf_id`: a further leg, or the session of a new SMF, which has only the
    /// legs that this SMF names.
    pub fn increase(&mut self, nf_id: &str, accesses: AccessSet) {
        if nf_id != UNKNOWN_NF && nf_id != self.owner {
            let before = std::mem::replace(&mut self.owner, nf_id.to_string());
            if before != UNKNOWN_NF {
                self.replaced.retain(|(nf, _)| nf != nf_id);
                self.replaced.push((before, std::mem::take(&mut self.legs)));
                if self.replaced.len() > MAX_REPLACED {
                    self.replaced.remove(0);
                }
            }
        }
        self.legs.insert_all(accesses);
    }

    /// DECREASE by `nf_id`. One that was replaced releases what it had, and not the session.
    pub fn decrease(&mut self, nf_id: &str, accesses: AccessSet) {
        match self.replaced.iter().position(|(nf, _)| nf == nf_id) {
            Some(index) => {
                self.replaced[index].1.remove_all(accesses);
                if self.replaced[index].1.is_empty() {
                    self.replaced.remove(index);
                }
            }
            None => self.legs.remove_all(accesses),
        }
    }

    /// UPDATE by `nf_id`, which has no effect of one that was replaced.
    pub fn update(&mut self, nf_id: &str, accesses: AccessSet) {
        if !self.is_replaced(nf_id) {
            self.legs = accesses;
        }
    }

    /// Keep only `counted` access types.
    pub fn restrict(&mut self, counted: AccessSet) {
        self.legs = self.legs.intersection(counted);
    }

    /// Take over the legs of `other`, a second entry of the same session.
    pub fn join(&mut self, other: PduSession) {
        self.legs.insert_all(other.legs);
        if self.owner == UNKNOWN_NF {
            (self.owner, self.replaced) = (other.owner, other.replaced);
        }
    }
}
