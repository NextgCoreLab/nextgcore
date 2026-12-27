//! UEs that move between NSAC service areas (#3008, TS 23.501 §5.15.11.1.2, TS 23.502
//! §4.2.11.2a).
//!
//! A UE that had the slice in another area, and finds the share of the new one used up, can get
//! an entry at the primary NSACF. The distributed one remembers it in [`AtPrimary`]: such a UE
//! is not counted here as well, and it leaves the primary NSACF when it leaves.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex as StdMutex, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nextgcore_sbi::sweep::{sweep, SweepLimits, Verdict};
use serde_json::{json, Value};
use tokio::sync::{oneshot, Mutex, OwnedMutexGuard};
use tokio::time::Instant;

use crate::context::{EacTransition, NsacfContext};
use crate::primary::{note, request, Answered, Kind, Waiting, PATIENCE};
use crate::shares::Counted;
use crate::{with_nsacf_context, AccessSet, AdmissionResult, SNssai, UpdateOutcome};

/// When releases that the primary NSACF did not confirm are sent again.
const AGAIN: Duration = Duration::from_secs(5);

/// When a release that was not confirmed is given up, in seconds.
const TOO_OLD: u64 = 24 * 3600;

/// How many releases can wait for each slice. The oldest are given up first.
const MOST: usize = 10_000;

/// Of one pass over them. The peer is the primary NSACF of a slice.
const LIMITS: SweepLimits = SweepLimits {
    per_peer: 8,
    global: 32,
    budget: Duration::from_secs(20),
};

/// The access types by the SUPI and the NF that registered them.
type Entries = BTreeMap<(String, String), AccessSet>;

/// The entries that a distributed NSACF has at the primary one.
#[derive(Debug, Clone, Default)]
pub struct AtPrimary {
    kept: Entries,
    /// To be released there: the primary NSACF did not confirm it yet.
    owed: BTreeMap<(String, String), Owed>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Owed {
    accesses: AccessSet,
    /// When the UE left, in seconds of the Unix time.
    since: u64,
}

fn now() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.map_or(0, |now| now.as_secs())
}

fn add(entries: &mut Entries, key: (String, String), accesses: AccessSet) {
    let entry = entries.entry(key).or_insert_with(AccessSet::empty);
    entry.insert_all(accesses);
}

fn remove(entries: &mut Entries, key: &(String, String), accesses: AccessSet) {
    if let Some(entry) = entries.get_mut(key) {
        entry.remove_all(accesses);
        if entry.is_empty() {
            entries.remove(key);
        }
    }
}

impl AtPrimary {
    fn of<'a>(&'a self, supi: &'a str) -> impl Iterator<Item = (&'a String, AccessSet)> {
        let from = (supi.to_string(), String::new());
        let entries = self.kept.range(from..);
        entries
            .take_while(move |((ue, _), _)| ue == supi)
            .map(|((_, nf), accesses)| (nf, *accesses))
    }

    fn knows(&self, supi: &str) -> bool {
        self.of(supi).next().is_some()
    }

    fn accesses(&self, key: &(String, String)) -> AccessSet {
        self.kept.get(key).copied().unwrap_or_else(AccessSet::empty)
    }

    /// The NF whose entry a request of `nf_id` is about: its own, or the only one, as for an
    /// entry that is here.
    fn registered_by(&self, supi: &str, nf_id: &str) -> Option<String> {
        let mut all = self.of(supi).map(|(nf, _)| nf);
        let first = all.next()?;
        let own = first == nf_id || all.next().is_none();
        let own = own.then(|| first.clone());
        own.or_else(|| {
            let key = (supi.to_string(), nf_id.to_string());
            self.kept.contains_key(&key).then_some(key.1)
        })
    }

    fn keep(&mut self, key: (String, String), accesses: AccessSet) {
        self.settle(&key, accesses);
        add(&mut self.kept, key, accesses);
    }

    fn owe(&mut self, key: (String, String), accesses: AccessSet, since: u64) {
        remove(&mut self.kept, &key, accesses);
        if accesses.is_empty() {
            return;
        }
        let none = AccessSet::empty();
        let owed = self.owed.entry(key).or_insert(Owed {
            accesses: none,
            since,
        });
        owed.accesses.insert_all(accesses);
        owed.since = since;
    }

    /// These are not owed any more.
    fn settle(&mut self, key: &(String, String), accesses: AccessSet) {
        if let Some(owed) = self.owed.get_mut(key) {
            owed.accesses.remove_all(accesses);
            if owed.accesses.is_empty() {
                self.owed.remove(key);
            }
        }
    }

    /// Give up what is owed for too long, and the oldest of more than [`MOST`]. How many of
    /// each.
    fn give_up(&mut self, now: u64) -> (usize, usize) {
        let before = self.owed.len();
        self.owed
            .retain(|_, owed| now.saturating_sub(owed.since) < TOO_OLD);
        let left = self.owed.len();
        let too_many = left.saturating_sub(MOST);
        if too_many > 0 {
            let mut all: Vec<_> = self
                .owed
                .iter()
                .map(|(k, o)| (o.since, k.clone()))
                .collect();
            all.sort();
            for (_, key) in all.into_iter().take(too_many) {
                self.owed.remove(&key);
            }
        }
        (before - left, too_many)
    }

    /// The members of the state file. None without entries.
    pub fn save(&self, quota: &mut Value) {
        if !self.kept.is_empty() {
            let entry = |((supi, nf), accesses): (&(String, String), &AccessSet)| {
                json!([supi, nf, accesses.to_json()])
            };
            quota["uesAtPrimary"] = self.kept.iter().map(entry).collect();
        }
        if !self.owed.is_empty() {
            let entry = |((supi, nf), owed): (&(String, String), &Owed)| {
                json!([supi, nf, owed.accesses.to_json(), owed.since])
            };
            quota["uesToRelease"] = self.owed.iter().map(entry).collect();
        }
    }

    pub fn load(quota: &Value) -> Self {
        let entries = |member: &str| {
            let entries = quota.get(member).and_then(Value::as_array);
            entries.into_iter().flatten()
        };
        let kept = |entry: &Value| {
            let text = |at: usize| entry.get(at)?.as_str().map(String::from);
            Some(((text(0)?, text(1)?), AccessSet::from_json(entry.get(2)?)?))
        };
        let owed = |entry: &Value| {
            let (key, accesses) = kept(entry)?;
            let since = entry.get(3).and_then(Value::as_u64);
            let since = since.unwrap_or_else(now);
            Some((key, Owed { accesses, since }))
        };
        Self {
            kept: entries("uesAtPrimary").filter_map(kept).collect(),
            owed: entries("uesToRelease").filter_map(owed).collect(),
        }
    }
}

type Due = (SNssai, (String, String));

impl NsacfContext {
    /// Read the entries at the primary NSACF; `None` when this is no distributed one for
    /// `s_nssai`.
    fn at_primary<R>(&self, s_nssai: &SNssai, read: impl FnOnce(&AtPrimary) -> R) -> Option<R> {
        self.held_share(s_nssai, Counted::Ues)?;
        self.with_quota(s_nssai, |quota| read(&quota.shares.at_primary))
    }

    fn change_at_primary(&self, s_nssai: &SNssai, change: impl FnOnce(&mut AtPrimary)) {
        self.with_quota(s_nssai, |quota| change(&mut quota.shares.at_primary));
        self.state_changed();
    }

    fn owed(&self) -> Vec<Due> {
        let mut all = Vec::new();
        self.change_quotas(|quota| {
            let owed = quota.shares.at_primary.owed.keys();
            all.extend(owed.map(|key| (quota.s_nssai.clone(), key.clone())));
        });
        // Not of a slice that is no longer in the configuration: whom to ask is not known.
        all.retain(|(slice, _)| self.held_share(slice, Counted::Ues).is_some());
        all
    }
}

fn change(s_nssai: &SNssai, change: impl FnOnce(&mut AtPrimary)) {
    with_nsacf_context(|c| c.change_at_primary(s_nssai, change));
}

/// The UE of a request.
#[derive(Clone, Copy)]
pub struct Ue<'a> {
    /// The NF that registers it.
    pub nf_id: &'a str,
    pub supi: &'a str,
    pub accesses: AccessSet,
    /// "UE already registered indication": it had the slice in another area.
    pub registered: bool,
}

impl Ue<'_> {
    fn key(&self) -> (String, String) {
        (self.supi.to_string(), self.nf_id.to_string())
    }
}

type Admission = (AdmissionResult, Option<EacTransition>);

const REFUSED: Admission = (AdmissionResult::RejectedQuotaExceeded, None);

enum Placed {
    /// The primary NSACF has the entry.
    There,
    /// It gave a higher limit.
    More,
    No,
}

impl Waiting {
    /// As [`Self::admit`], for a UE that can get, or has, an entry at the primary NSACF.
    pub async fn admit_ue(
        &mut self,
        s_nssai: &SNssai,
        ue: Ue<'_>,
        info: impl Fn() -> Value,
        admit: impl Fn() -> Admission,
    ) -> Admission {
        let full = |(result, _): &Admission| *result == AdmissionResult::RejectedQuotaExceeded;
        let entries = |at: &AtPrimary| (at.knows(ue.supi), at.accesses(&ue.key()));
        let known = with_nsacf_context(|c| c.at_primary(s_nssai, entries)).flatten();
        let (mut there, accesses) = known.unwrap_or((false, AccessSet::empty()));
        if there && ue.accesses.difference(accesses).is_empty() {
            return (AdmissionResult::Admitted, None);
        }
        if !there && !ue.registered {
            return self.admit(s_nssai, Counted::Ues, info, admit, full).await;
        }
        loop {
            if !there {
                let outcome = admit();
                if !full(&outcome) {
                    return outcome;
                }
            }
            let held = with_nsacf_context(|c| c.held_share(s_nssai, Counted::Ues)).flatten();
            let Some((slice, _)) = held else {
                // The primary NSACF itself, for a UE of its own area.
                if crate::reclaim::free(s_nssai, Counted::Ues, None, self.until()).await {
                    continue;
                }
                return REFUSED;
            };
            let (reply, placed) = oneshot::channel();
            tokio::spawn(place(slice, ue.key(), ue.accesses, info(), reply));
            match tokio::time::timeout_at(self.until(), placed).await {
                Ok(Ok(Placed::There)) => return (AdmissionResult::Admitted, None),
                Ok(Ok(Placed::More)) => there = false,
                _ => return REFUSED,
            }
        }
    }

    /// As [`Self::admit`], for an UPDATE: of an entry at the primary NSACF it is made there.
    pub async fn update_ue(
        &mut self,
        s_nssai: &SNssai,
        ue: Ue<'_>,
        info: impl Fn() -> Value,
        update: impl Fn() -> UpdateOutcome,
    ) -> UpdateOutcome {
        let registered_by = |at: &AtPrimary| at.registered_by(ue.supi, ue.nf_id);
        let nf = with_nsacf_context(|c| {
            let nf = c.at_primary(s_nssai, registered_by)??;
            Some((c.held_share(s_nssai, Counted::Ues)?.0, nf))
        });
        let Some((slice, nf)) = nf.flatten() else {
            let full = crate::update_is_full;
            let counted = Counted::Ues;
            return self.admit(s_nssai, counted, info, update, full).await;
        };
        let key = (ue.supi.to_string(), nf);
        let (accesses, info) = (ue.accesses, info());
        let request = tokio::spawn(async move {
            let _turn = turn_of(&slice, &key.0).await;
            let answer = request(&slice, Counted::Ues, "UPDATE", info, &key.1).await;
            note(
                &slice,
                Counted::Ues,
                &answer,
                "The UE keeps its access type",
            );
            let updated = matches!(answer, Ok(Answered::Done));
            if updated {
                change(&slice, |at| {
                    at.kept.insert(key, accesses);
                });
            }
            updated
        });
        match tokio::time::timeout_at(self.until(), request).await {
            Ok(Ok(true)) => UpdateOutcome::Updated(None),
            _ => UpdateOutcome::Rejected(AdmissionResult::RejectedQuotaExceeded),
        }
    }

    /// The UE has no entry here: "the NSACF sends a delegation request of NSAC to the Primary
    /// NSACF". When that one does not confirm the release now, it gets it again later.
    pub async fn release_ue(&mut self, s_nssai: &SNssai, ue: Ue<'_>) {
        let held = with_nsacf_context(|c| c.held_share(s_nssai, Counted::Ues)).flatten();
        let Some((slice, _)) = held else {
            return;
        };
        let mut key = ue.key();
        change(&slice, |at| {
            if let Some(nf) = at.registered_by(ue.supi, ue.nf_id) {
                key.1 = nf;
            }
            at.owe(key.clone(), ue.accesses, now());
        });
        let release = tokio::spawn(async move {
            release(&slice, &key).await;
            release_later();
        });
        let _ = tokio::time::timeout_at(self.until(), release).await;
    }
}

/// Ask the primary NSACF for an entry of this UE, or for a higher limit.
async fn place(
    slice: SNssai,
    key: (String, String),
    accesses: AccessSet,
    mut info: Value,
    reply: oneshot::Sender<Placed>,
) {
    let _turn = turn_of(&slice, &key.0).await;
    if reply.is_closed() {
        return;
    }
    let known = with_nsacf_context(|c| c.at_primary(&slice, |at| at.accesses(&key))).flatten();
    let new = accesses.difference(known.unwrap_or_else(AccessSet::empty));
    info["ueRegInd"] = json!(true);
    let answer = request(&slice, Counted::Ues, "INCREASE", info, &key.1).await;
    note(&slice, Counted::Ues, &answer, "The limit counts as reached");
    let placed = match answer {
        Ok(Answered::Done) => {
            change(&slice, |at| at.keep(key.clone(), accesses));
            Placed::There
        }
        Ok(Answered::Share { .. }) => {
            // It has no entry of this UE, not even one that it had before.
            change(&slice, |at| at.kept.retain(|(supi, _), _| *supi != key.0));
            Placed::More
        }
        Ok(Answered::NothingLeft) => Placed::No,
        Err(failure) => {
            // The UE is refused, and may have an entry there.
            if failure.kind == Kind::Unknown {
                change(&slice, |at| at.owe(key.clone(), new, now()));
                release_later();
            }
            Placed::No
        }
    };
    if let Err(Placed::There) = reply.send(placed) {
        // Too late: the UE is refused.
        change(&slice, |at| at.owe(key, new, now()));
        release_later();
    }
}

/// Release what is owed for this UE. It stays owed, unless the primary NSACF confirms it or
/// refuses it in a way that another try does not change.
async fn release(slice: &SNssai, key: &(String, String)) -> Verdict {
    let _turn = turn_of(slice, &key.0).await;
    let owed = |at: &AtPrimary| at.owed.get(key).map(|owed| owed.accesses);
    let owed = with_nsacf_context(|c| c.at_primary(slice, owed)).flatten();
    let Some(accesses) = owed.flatten() else {
        return Verdict::Answered;
    };
    let types = accesses.to_json();
    let mut info = json!({ "supi": key.0, "anType": types[0] });
    if let Some(additional) = types.get(1) {
        info["additionalAnType"] = additional.clone();
    }
    let answer = request(slice, Counted::Ues, "DECREASE", info, &key.1).await;
    let refused = match &answer {
        Ok(Answered::Done) => None,
        Ok(_) => Some("it failed for the slice"),
        Err(failure) if failure.kind == Kind::Refused => Some(failure.why.as_str()),
        Err(_) => {
            note(slice, Counted::Ues, &answer, "It gets the release again");
            return Verdict::PeerDown;
        }
    };
    if let Some(why) = refused {
        log::warn!(
            "The primary NSACF for S-NSSAI[{}] refused the release of a UE, which is given up: \
             {why}",
            slice.to_key()
        );
    } else {
        note(slice, Counted::Ues, &answer, "");
    }
    change(slice, |at| at.settle(key, accesses));
    Verdict::Answered
}

fn owed() -> Vec<Due> {
    with_nsacf_context(|c| c.owed()).unwrap_or_default()
}

/// Give up the releases that are too old or too many.
fn give_up() {
    let mut slices: Vec<SNssai> = owed().into_iter().map(|(slice, _)| slice).collect();
    slices.dedup();
    for slice in slices {
        let mut given_up = (0, 0);
        change(&slice, |at| given_up = at.give_up(now()));
        let (old, many) = given_up;
        if old + many > 0 {
            log::warn!(
                "{} releases of UEs that the primary NSACF for S-NSSAI[{}] did not confirm are \
                 given up: {old} older than {} hours, {many} over the limit of {MOST}. It may \
                 still count these UEs",
                old + many,
                slice.to_key(),
                TOO_OLD / 3600
            );
        }
    }
}

/// Send what is owed once.
async fn release_owed() {
    give_up();
    let of_slice = |(slice, key): Due| (slice.to_key(), (slice, key));
    let work = |_, (slice, key): Due, ()| async move { (release(&slice, &key).await, ()) };
    sweep(LIMITS, owed().into_iter().map(of_slice), || (), work).await;
}

/// Send what is owed until all of it is confirmed.
pub fn release_later() {
    static RUNS: AtomicBool = AtomicBool::new(false);
    if owed().is_empty() || RUNS.swap(true, Ordering::SeqCst) {
        return;
    }
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(AGAIN).await;
            release_owed().await;
            if owed().is_empty() {
                RUNS.store(false, Ordering::SeqCst);
                // One that came in between found this task running.
                if owed().is_empty() || RUNS.swap(true, Ordering::SeqCst) {
                    return;
                }
            }
        }
    });
}

type Turns = HashMap<(SNssai, String), Weak<Mutex<()>>>;

/// One request at a time for each UE: a release does not overtake the entry it is about.
async fn turn_of(slice: &SNssai, supi: &str) -> OwnedMutexGuard<()> {
    static TURNS: LazyLock<StdMutex<Turns>> = LazyLock::new(StdMutex::default);
    let turn = {
        let mut turns = TURNS.lock().unwrap_or_else(|e| e.into_inner());
        turns.retain(|_, turn| turn.strong_count() > 0);
        let key = (slice.clone(), supi.to_string());
        let running = turns.get(&key).and_then(Weak::upgrade);
        running.unwrap_or_else(|| {
            let turn = Arc::new(Mutex::new(()));
            turns.insert(key, Arc::downgrade(&turn));
            turn
        })
    };
    turn.lock_owned().await
}

impl Waiting {
    fn until(&mut self) -> Instant {
        *self.until.get_or_insert_with(|| Instant::now() + PATIENCE)
    }
}

#[cfg(test)]
#[path = "tests/moved.rs"]
mod tests;
