//! The run in which an NF gives a UDM the data of its UEs again (TS 23.527 §6.7.2 step 6,
//! #3567): paced, so that "high processing/signalling load due to resynchronization traffic"
//! is avoided, and without an end while the UDM cannot answer.
//!
//! The UEs of a network can have several UDMs, one for each group. So a UDM that does not
//! answer has a pause of its own: its UEs wait, and those of the others go on. A UE that more
//! than one UDM serves goes to one that answers.
//!
//! The run knows keys only. What is sent for a key is up to the NF, which looks at the UE
//! again directly before.

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::hash::Hash;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use serde::Deserialize;
use tokio::time::Instant;

use crate::error::{SbiError, SbiResult};
use crate::message::SbiResponse;

/// How fast a run is, as in the configuration of an NF. None of the defaults is measured.
#[derive(Debug, Clone, Copy, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Pace {
    /// Requests that wait for their answer at the same time.
    pub at_once: usize,
    /// UEs started each second.
    pub per_second: f64,
    /// The same when the UDM named a time by which all has to be done.
    pub per_second_at_most: f64,
    /// A run starts at a random time within this, so that not all NFs start together. In the
    /// configuration it is `starts_within_secs`.
    #[serde(rename = "starts_within_secs", deserialize_with = "seconds")]
    pub starts_within: Duration,
}

impl Default for Pace {
    fn default() -> Self {
        Self {
            at_once: 8,
            per_second: 50.0,
            per_second_at_most: 500.0,
            starts_within: Duration::from_secs(10),
        }
    }
}

fn seconds<'de, D: serde::Deserializer<'de>>(from: D) -> Result<Duration, D::Error> {
    u32::deserialize(from).map(|secs| Duration::from_secs(secs.into()))
}

impl Pace {
    /// Whether a run can work with these values.
    pub fn check(&self) -> Result<(), String> {
        if !(1..=1000).contains(&self.at_once) {
            return Err("at_once is not from 1 to 1000".to_string());
        }
        if !(0.1..=100_000.0).contains(&self.per_second) {
            return Err("per_second is not from 0.1 to 100000".to_string());
        }
        if !(self.per_second..=100_000.0).contains(&self.per_second_at_most) {
            return Err("per_second_at_most is not from per_second to 100000".to_string());
        }
        Ok(())
    }
}

/// How often a UE is tried. Only an answer about the UE counts.
const TRIES: u8 = 5;

/// The pause after an overload or without an answer, doubled up to the longest one.
const FIRST_PAUSE: Duration = Duration::from_secs(1);
const LONGEST_PAUSE: Duration = Duration::from_secs(60);

/// What came of the request for one UE.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Done,
    /// There is nothing to restore any more, and no UDM was asked.
    Nothing,
    /// It is not the time for this UE, and no UDM was asked. It has another turn after the
    /// others.
    Later,
    /// Another NF registered the UE later: no error, and not tried again.
    Outdated,
    /// No answer, or the UDM cannot serve anybody now. With the time that it asks to wait.
    Busy(Option<Duration>),
    /// No UDM is found for this UE. That is no reason for the others to wait.
    NoUdm,
    /// The UDM refuses this UE.
    Refused,
    /// Another failure. It is about this UE only when others are served meanwhile.
    Failed,
}

/// The causes of a 403 or 404 that are about the UE (TS 29.503 Table 6.2.7.3-1).
const ABOUT_THE_UE: [&str; 11] = [
    "UNKNOWN_5GS_SUBSCRIPTION",
    "NO_PS_SUBSCRIPTION",
    "ROAMING_NOT_ALLOWED",
    "USER_NOT_FOUND",
    "CONTEXT_NOT_FOUND",
    "ACCESS_NOT_ALLOWED",
    "RAT_NOT_ALLOWED",
    "DNN_NOT_ALLOWED",
    "REAUTHENTICATION_REQUIRED",
    "SERVICE_NOT_PROVISIONED",
    "SERVICE_NOT_ALLOWED",
];

impl Outcome {
    /// Of an answer that is no success, by its status and cause; `None` without an answer.
    pub fn of_failure(
        status: Option<u16>,
        cause: Option<&str>,
        retry_after: Option<Duration>,
    ) -> Self {
        match (status, cause) {
            // 502 and 504: the UDM has no UDR.
            (None | Some(429 | 502..=504), _) => Self::Busy(retry_after),
            (Some(403 | 404), Some(cause)) if ABOUT_THE_UE.contains(&cause) => Self::Refused,
            // Also a 401, and a 403 for the access token: they are the same for every UE.
            _ => Self::Failed,
        }
    }

    /// Of the answer to a request.
    pub fn of_answer(answer: &SbiResult<SbiResponse>) -> Self {
        let answer = match answer {
            Ok(answer) if answer.is_success() => return Self::Done,
            Ok(answer) => answer,
            Err(SbiError::NoProducer(_)) => return Self::NoUdm,
            Err(_) => return Self::of_failure(None, None, None),
        };
        let content = answer.http.content.as_deref().unwrap_or_default();
        let problem: serde_json::Value = serde_json::from_str(content).unwrap_or_default();
        let retry_after = answer.http.get_header("Retry-After");
        let retry_after = retry_after.and_then(|v| v.trim().parse().ok());
        Self::of_failure(
            Some(answer.status),
            problem["cause"].as_str(),
            retry_after.map(Duration::from_secs),
        )
    }
}

/// The counts of a [`Run`], for the metrics of the NF.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    /// The UEs that are not restored yet.
    pub waiting: usize,
    pub restored: u64,
    pub outdated: u64,
    /// Given up after the last try.
    pub given_up: u64,
}

/// Where a UE can be restored.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Place {
    /// The UDM with this NF instance ID.
    Nf(String),
    /// The one of the configuration.
    Configured,
    /// The SCP, which finds the UDM. When its answer names the UDM, the UE is one of
    /// [`Self::Nf`] for the run, though it is still sent to the SCP. The others count as one.
    Scp,
}

impl std::fmt::Display for Place {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Nf(id) => write!(f, "UDM {id}"),
            Self::Configured => write!(f, "UDM"),
            Self::Scp => write!(f, "UDM behind the SCP"),
        }
    }
}

/// What an NF does for the UE of a key.
pub trait Restore<K>: Send + Sync + 'static {
    /// The places that serve the UE as the NF knows them now, the one to take first at the
    /// front. This is asked often, also for UEs that have to wait.
    fn places(&self, key: &K) -> impl Future<Output = Vec<Place>> + Send;

    /// Give `at` the data of the UE. The requests are sent in this task, not in one of their own.
    fn send(&self, key: K, at: Place) -> impl Future<Output = Outcome> + Send;
}

/// What is known of a UE that is not restored yet.
#[derive(Clone, Default)]
struct Tries {
    count: u8,
    /// Where the last answer was from, and [`State::served`] of it then.
    answered: Option<(Place, u64)>,
    /// It waits because of a failure that is not the UDM's for all.
    failed: bool,
    /// The last request had no answer: others go first.
    unanswered: bool,
    /// These places know no UDM for it.
    no_udm: Option<Vec<Place>>,
    /// The last UDM that the SCP named as one that could not serve it, or the SCP when it named
    /// none then. `None` again after an outcome other than [`Outcome::Busy`].
    behind_the_scp: Option<Place>,
    /// It goes before the others the next time that it is sorted.
    first: bool,
}

/// The UEs that the same places serve, in the order of their turn.
struct Lane<K> {
    /// Sorted. Empty: those that no known UDM serves.
    places: Vec<Place>,
    new: VecDeque<K>,
    unanswered: VecDeque<K>,
}

/// Nobody is sent to a place before `until`. Then one UE shows whether it answers again, each
/// time another one. The place `None` is that of the UEs without a UDM.
struct Pause {
    until: Instant,
    length: Duration,
    /// The one UE is under way.
    probing: bool,
    /// The log has a warning of it.
    told: bool,
}

/// Whether a UE of a lane can be sent.
enum Way {
    Open,
    /// As the one that shows whether this place answers again.
    Probe(Option<Place>),
    /// Not before this time, or before the one that is under way has its answer.
    Closed(Option<Instant>),
}

enum Next<K> {
    /// The key, the places of its lane, and what it is the probe of.
    Send(K, Vec<Place>, Option<Option<Place>>),
    Wait(Option<Instant>),
}

struct State<K> {
    /// Those whose places are not known, or may have changed.
    unsorted: VecDeque<K>,
    /// The lanes, the one whose turn is next at the front.
    lanes: VecDeque<Lane<K>>,
    pauses: HashMap<Option<Place>, Pause>,
    /// Those that were refused, or have to wait for themselves, for the next round.
    refused: Vec<K>,
    /// All of them. One that is not here is not wanted any more.
    open: HashMap<K, Tries>,
    /// How many answers about their UE each place has given.
    served: HashMap<Place, u64>,
    /// How many UEs wait after an [`Outcome::Failed`].
    failing: usize,
    /// Those that are sent now, and those of them that were added again meanwhile.
    sent: HashSet<K>,
    again: HashSet<K>,
    running: bool,
    /// The random start of the run is not reached: only those of [`Run::first`] have a turn.
    held: bool,
    /// When all has to be done.
    until: Option<Instant>,
    late_told: bool,
    /// When the last warning of a pause was written: one a minute at most.
    pause_told_at: Option<Instant>,
    counts: Counts,
}

impl<K> Default for State<K> {
    fn default() -> Self {
        Self {
            unsorted: VecDeque::new(),
            lanes: VecDeque::new(),
            pauses: HashMap::new(),
            refused: Vec::new(),
            open: HashMap::new(),
            served: HashMap::new(),
            failing: 0,
            sent: HashSet::new(),
            again: HashSet::new(),
            running: false,
            held: false,
            until: None,
            late_told: false,
            pause_told_at: None,
            counts: Counts::default(),
        }
    }
}

impl<K: Clone + Eq + Hash> State<K> {
    /// Nobody is sent to `place` for `wait`, or for twice its last pause.
    fn pause(&mut self, place: Option<Place>, wait: Option<Duration>) {
        let now = Instant::now();
        let before = self.pauses.get(&place);
        let length = before.map_or(FIRST_PAUSE, |p| (p.length * 2).min(LONGEST_PAUSE));
        let mut told = before.is_some_and(|p| p.told);
        let told_lately = |at: Instant| now - at < LONGEST_PAUSE;
        if !told && !self.pause_told_at.is_some_and(told_lately) {
            told = true;
            self.pause_told_at = Some(now);
            let waiting = self.open.len();
            match &place {
                Some(place) => log::warn!(
                    "The {place} cannot take the restored data of the UEs now. {waiting} UEs are \
                     not restored yet"
                ),
                None => log::warn!(
                    "No UDM is known for some UEs whose data is to be restored: they wait. \
                     {waiting} UEs are not restored yet"
                ),
            }
        }
        let wait = wait.map_or(length, |wait| wait.clamp(FIRST_PAUSE, 60 * LONGEST_PAUSE));
        let pause = Pause {
            until: now + wait,
            length,
            probing: false,
            told,
        };
        self.pauses.insert(place, pause);
    }

    /// `place` answers again, or there is a UDM for one that had none.
    fn end_pause(&mut self, place: &Option<Place>) {
        let told = self.pauses.remove(place).is_some_and(|pause| pause.told);
        if place.is_none() {
            // The others may have one too.
            for key in self.take_lanes(|lane| lane.places.is_empty()) {
                if let Some(tries) = self.open.get_mut(&key) {
                    tries.no_udm = None;
                }
                self.unsorted.push_back(key);
            }
        }
        if told && !self.pauses.values().any(|pause| pause.told) {
            log::info!("The UDM answers again: {} UEs are left", self.open.len());
        }
    }

    /// The UEs of the lanes that are `wanted`, which are gone then.
    fn take_lanes(&mut self, wanted: impl Fn(&Lane<K>) -> bool) -> Vec<K> {
        let (taken, kept) = std::mem::take(&mut self.lanes)
            .into_iter()
            .partition::<Vec<_>, _>(wanted);
        self.lanes = kept.into();
        let keys = taken.into_iter();
        keys.flat_map(|lane| lane.new.into_iter().chain(lane.unanswered))
            .collect()
    }

    fn way_to(&self, places: &[Place]) -> Way {
        let nowhere = places.is_empty().then_some(None);
        let places = places.iter().cloned().map(Some).chain(nowhere);
        let now = Instant::now();
        let (mut probe, mut until) = (None, None::<Instant>);
        for place in places {
            match self.pauses.get(&place) {
                None => return Way::Open,
                Some(pause) if pause.probing => {}
                Some(pause) if pause.until <= now => probe = probe.or(Some(place)),
                Some(pause) => until = Some(until.map_or(pause.until, |u| u.min(pause.until))),
            }
        }
        probe.map_or(Way::Closed(until), Way::Probe)
    }

    /// The `places` that the NF knows, or the UDM that the SCP named.
    fn known_places(&self, key: &K, places: Vec<Place>) -> Vec<Place> {
        let named = self.open.get(key).and_then(|t| t.behind_the_scp.clone());
        match named {
            Some(udm) if places == [Place::Scp] => vec![udm],
            _ => places,
        }
    }

    /// Put a UE that these places serve into its lane.
    fn sort(&mut self, key: K, places: Vec<Place>) {
        if self.sent.contains(&key) {
            return;
        }
        let mut places = self.known_places(&key, places);
        let Some(tries) = self.open.get_mut(&key) else {
            return;
        };
        places.sort();
        places.dedup();
        if tries.no_udm.as_ref() == Some(&places) {
            places.clear();
        } else {
            tries.no_udm = None;
        }
        let unanswered = tries.unanswered;
        let first = std::mem::take(&mut tries.first);
        if places.is_empty() && !self.pauses.contains_key(&None) {
            self.pause(None, None);
        }
        let at = match self.lanes.iter().position(|lane| lane.places == places) {
            Some(at) => at,
            None => {
                self.lanes.push_back(Lane {
                    places,
                    new: VecDeque::new(),
                    unanswered: VecDeque::new(),
                });
                self.lanes.len() - 1
            }
        };
        match (first, unanswered) {
            (true, _) => self.lanes[at].new.push_front(key),
            (_, true) => self.lanes[at].unanswered.push_back(key),
            _ => self.lanes[at].new.push_back(key),
        }
    }

    /// The next UE whose places are to be found.
    fn next_to_sort(&mut self) -> Option<K> {
        let next = self.unsorted.front()?;
        if self.held && !self.open.get(next).is_some_and(|tries| tries.first) {
            return None;
        }
        self.unsorted.pop_front()
    }

    /// The next UE to send. Without a `free` slot only one that shows whether a place answers
    /// again: it can take long, and the UEs of the other places do not wait for that.
    fn next(&mut self, free: bool) -> Next<K> {
        let mut earliest = None::<Instant>;
        for at in 0..self.lanes.len() {
            let probe = match self.way_to(&self.lanes[at].places) {
                Way::Open if free => None,
                Way::Open => continue,
                Way::Probe(place) => Some(place),
                Way::Closed(until) => {
                    earliest = earliest.into_iter().chain(until).min();
                    continue;
                }
            };
            let lane = &mut self.lanes[at];
            while let Some(key) = lane.new.pop_front().or_else(|| lane.unanswered.pop_front()) {
                if !self.open.contains_key(&key) || !self.sent.insert(key.clone()) {
                    continue;
                }
                let places = lane.places.clone();
                if let Some(pause) = probe.as_ref().and_then(|p| self.pauses.get_mut(p)) {
                    pause.probing = true;
                }
                // The other lanes have their turn first.
                if let Some(lane) = self.lanes.remove(at) {
                    self.lanes.push_back(lane);
                }
                return Next::Send(key, places, probe);
            }
        }
        self.lanes
            .retain(|lane| !(lane.new.is_empty() && lane.unanswered.is_empty()));
        Next::Wait(earliest)
    }

    /// The UE goes back to those that wait. It was not sent, or had no answer.
    fn put_back(&mut self, key: K) {
        self.sent.remove(&key);
        self.again.remove(&key);
        if self.open.contains_key(&key) {
            self.unsorted.push_back(key);
        }
    }

    /// Where the UE of [`Next::Send`] goes, now that its `places` are found again; `None` when
    /// it has to wait.
    fn admit(
        &mut self,
        key: &K,
        probe: Option<&Option<Place>>,
        places: Vec<Place>,
    ) -> Option<Place> {
        let places = self.known_places(key, places);
        let mut sorted = places.clone();
        sorted.sort();
        sorted.dedup();
        let is_open = |place: &Place| !self.pauses.contains_key(&Some(place.clone()));
        match probe {
            // The one of those without a UDM.
            Some(None) => {
                let tries = self.open.get(key);
                let is_known = tries.is_some_and(|tries| tries.no_udm.as_ref() == Some(&sorted));
                if !sorted.is_empty() && !is_known {
                    self.end_pause(&None);
                    self.put_back(key.clone());
                    return None;
                }
                let place = places.iter().find(|place| is_open(place)).cloned();
                if place.is_none() {
                    self.pause(None, None);
                    if let Some(tries) = self.open.get_mut(key) {
                        tries.unanswered = true;
                    }
                    self.put_back(key.clone());
                }
                place
            }
            // Another UDM serves the UE now.
            Some(Some(place)) if !places.contains(place) => {
                if let Some(pause) = self.pauses.get_mut(&Some(place.clone())) {
                    pause.probing = false;
                }
                self.put_back(key.clone());
                None
            }
            Some(place) => place.clone(),
            None => {
                let place = places.iter().find(|place| is_open(place)).cloned();
                if place.is_none() {
                    self.put_back(key.clone());
                }
                place
            }
        }
    }

    /// The UE is not open any more.
    fn close(&mut self, key: &K) {
        if self.open.remove(key).is_some_and(|tries| tries.failed) {
            self.failing -= 1;
            self.failure_ended();
        }
    }

    /// One line when the last UE that waited for a failure is through, not one for each try.
    fn failure_ended(&self) {
        if self.failing == 0 {
            log::info!("No UE waits for a failure of the UDM any more");
        }
    }

    /// `outcome` is that of the UE of [`Next::Send`], which went to `at` as [`Self::admit`]
    /// says. `asked` is the UDM that the SCP named, `at` without one.
    fn note(
        &mut self,
        key: K,
        lane: Vec<Place>,
        probe: Option<Option<Place>>,
        at: Place,
        asked: Place,
        outcome: Outcome,
    ) {
        let has_no_udm = probe == Some(None);
        let place = Some(at.clone());
        let is_probe = probe.as_ref() == Some(&place);
        let nobody_was_asked = matches!(outcome, Outcome::Nothing | Outcome::Later);
        if nobody_was_asked {
            // Another UE shows whether the place answers.
            if let Some(pause) = probe.as_ref().and_then(|p| self.pauses.get_mut(p)) {
                pause.probing = false;
            }
        }
        if let Outcome::Busy(wait) = outcome {
            let is_other = asked != at;
            if is_probe && is_other && at == Place::Scp {
                // The SCP answers.
                self.end_pause(&place);
            } else if is_probe {
                self.pause(place, wait);
            }
            // Several requests that were under way together make one pause.
            let place = Some(asked.clone());
            if !self.pauses.contains_key(&place) {
                self.pause(place, wait);
            }
            if has_no_udm {
                self.pause(None, None);
            }
            if let Some(tries) = self.open.get_mut(&key) {
                tries.unanswered = true;
                if is_other {
                    tries.behind_the_scp = Some(asked);
                }
            }
            if is_probe {
                // Another UDM may serve the others by now.
                let mut closed = Vec::new();
                for lane in &self.lanes {
                    let has_it = lane.places.contains(&at);
                    if has_it && !matches!(self.way_to(&lane.places), Way::Open) {
                        closed.push(lane.places.clone());
                    }
                }
                let others = self.take_lanes(|lane| closed.contains(&lane.places));
                self.unsorted.extend(others);
            }
            // Behind the others: the next one to show whether the place answers is one of them.
            self.put_back(key);
            return;
        }
        // An answer to a request from before the pause does not end it.
        if is_probe && !nobody_was_asked {
            self.end_pause(&place);
        }
        if outcome == Outcome::NoUdm {
            if has_no_udm || !self.pauses.contains_key(&None) {
                self.pause(None, None);
            }
            if let Some(tries) = self.open.get_mut(&key) {
                tries.unanswered = true;
                let by_the_scp = tries.behind_the_scp.take().is_some();
                let lane = if by_the_scp { vec![Place::Scp] } else { lane };
                tries.no_udm.get_or_insert(lane);
            }
            self.put_back(key);
            return;
        }
        if has_no_udm && !nobody_was_asked {
            self.end_pause(&None);
        }
        self.sent.remove(&key);
        let again = self.again.remove(&key);
        if outcome == Outcome::Later {
            if let Some(tries) = self.open.get_mut(&key) {
                tries.behind_the_scp = None;
                self.refused.push(key);
                return;
            }
        }
        let served = self.served.entry(asked.clone()).or_default();
        let Some(tries) = self.open.get_mut(&key) else {
            return;
        };
        let failed = outcome == Outcome::Failed;
        let before = std::mem::replace(&mut tries.failed, failed);
        let others_were_served = match &tries.answered {
            Some((place, before)) => *place == asked && *served > *before,
            None => false,
        };
        if outcome == Outcome::Refused || (failed && others_were_served) {
            tries.count += 1;
        }
        tries.answered = Some((asked, *served));
        (tries.unanswered, tries.no_udm, tries.behind_the_scp) = (false, None, None);
        let last = tries.count >= TRIES;
        if !failed && !nobody_was_asked {
            *served += 1;
        }
        if failed && !before {
            self.failing += 1;
            if self.failing == 1 {
                log::warn!(
                    "The UDM fails for a UE: it waits, and is tried again until it is served"
                );
            }
        } else if before && !failed {
            self.failing -= 1;
            self.failure_ended();
        }
        // Another loss, after this request was made.
        if again {
            self.unsorted.push_back(key);
            return;
        }
        match outcome {
            Outcome::Refused | Outcome::Failed if !last => {
                self.refused.push(key);
                return;
            }
            Outcome::Refused | Outcome::Failed => self.counts.given_up += 1,
            Outcome::Outdated => self.counts.outdated += 1,
            _ => self.counts.restored += 1,
        }
        self.close(&key);
    }
}

/// One run at a time for an NF: more UEs are added to the one that is under way.
pub struct Run<K> {
    pace: Pace,
    state: Mutex<State<K>>,
    /// There are UEs in [`State::unsorted`], or in a lane.
    to_sort: tokio::sync::Notify,
    to_send: tokio::sync::Notify,
}

impl<K: Clone + Eq + Hash + Send + Sync + 'static> Run<K> {
    pub fn new(pace: Pace) -> Arc<Self> {
        Arc::new(Self {
            pace,
            state: Mutex::default(),
            to_sort: tokio::sync::Notify::new(),
            to_send: tokio::sync::Notify::new(),
        })
    }

    fn state(&self) -> MutexGuard<'_, State<K>> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn pace(&self) -> Pace {
        self.pace
    }

    pub fn counts(&self) -> Counts {
        let state = self.state();
        Counts {
            waiting: state.open.len(),
            ..state.counts
        }
    }

    /// Whether `key` is not restored yet, and is still tried.
    pub fn is_waiting(&self, key: &K) -> bool {
        self.state().open.contains_key(key)
    }

    /// `key` needs no restoration any more: its UE registered by itself, or left.
    pub fn forget(&self, key: &K) {
        let mut state = self.state();
        state.close(key);
        state.again.remove(key);
        self.to_send.notify_one();
    }

    /// Restore `keys` with `work`, all of them before `within` has passed if there is one. A
    /// key that waits already is there once. A single UE does not wait for a random start.
    ///
    /// A run that is under way goes on with the `work` that it was started with.
    pub fn add(
        self: &Arc<Self>,
        keys: impl IntoIterator<Item = K>,
        within: Option<Duration>,
        work: impl Restore<K>,
    ) {
        let mut state = self.state();
        let mut known = HashSet::new();
        for key in keys {
            if let Some(tries) = state.open.get_mut(&key) {
                tries.count = 0;
                known.insert(key);
            } else {
                state.open.insert(key.clone(), Tries::default());
                if state.sent.contains(&key) {
                    state.again.insert(key);
                } else {
                    state.unsorted.push_back(key);
                }
            }
        }
        if !known.is_empty() {
            let sent: Vec<K> = state.sent.intersection(&known).cloned().collect();
            state.again.extend(sent);
        }
        if let Some(until) = within.map(|within| Instant::now() + within) {
            state.until = Some(state.until.map_or(until, |other| other.min(until)));
            state.late_told = false;
        }
        if state.running {
            self.to_sort.notify_one();
            return;
        }
        if state.open.is_empty() {
            return;
        }
        state.running = true;
        state.held = true;
        let random = match state.open.len() {
            1 => 0.0,
            _ => rand::random::<f64>(),
        };
        let within = within.map_or(self.pace.starts_within, |within| {
            self.pace.starts_within.min(within / 10)
        });
        let run = self.clone();
        let start = Instant::now() + within.mul_f64(random);
        tokio::spawn(async move {
            let work = Arc::new(work);
            let begin = async {
                tokio::time::sleep_until(start).await;
                run.state().held = false;
                run.to_sort.notify_one();
                std::future::pending::<()>().await;
            };
            tokio::select! {
                () = begin => {}
                () = run.sort_out(&*work) => {}
                () = run.work_off(&work) => {}
            }
        });
    }

    /// Restore those of `keys` that wait before the others, and without the random start of the
    /// run. The pace is kept, and so is the pause of a UDM that does not answer. A key that does
    /// not wait is ignored. Whether one waits.
    pub fn first(&self, keys: &HashSet<K>) -> bool {
        let mut state = self.state();
        let mut found = false;
        for key in keys {
            // One that is under way has its turn.
            if state.sent.contains(key) {
                continue;
            }
            if let Some(tries) = state.open.get_mut(key) {
                tries.first = true;
                found = true;
            }
        }
        if !found {
            return false;
        }
        // One whose places are being found is in none of these, and keeps its mark.
        let State {
            unsorted,
            lanes,
            refused,
            open,
            sent,
            ..
        } = &mut *state;
        let mut taken = Vec::new();
        let mut stays = |key: &K| {
            let goes = keys.contains(key) && open.contains_key(key) && !sent.contains(key);
            if goes {
                taken.push(key.clone());
            }
            !goes
        };
        unsorted.retain(&mut stays);
        refused.retain(&mut stays);
        for lane in lanes.iter_mut() {
            lane.new.retain(&mut stays);
            lane.unanswered.retain(&mut stays);
        }
        for key in taken {
            unsorted.push_front(key);
        }
        self.to_sort.notify_one();
        true
    }

    /// Finds the places of the UEs, without the pace of the requests: a UE whose UDM is down
    /// takes no time from the others. It does not end.
    async fn sort_out(&self, work: &impl Restore<K>) {
        let mut sorted = 0_u32;
        loop {
            let key = self.state().next_to_sort();
            let Some(key) = key else {
                self.to_send.notify_one();
                self.to_sort.notified().await;
                continue;
            };
            if !self.state().open.contains_key(&key) {
                continue;
            }
            let places = work.places(&key).await;
            self.state().sort(key, places);
            sorted = sorted.wrapping_add(1);
            if sorted % 64 == 1 {
                self.to_send.notify_one();
                tokio::task::yield_now().await;
            }
        }
    }

    async fn work_off<W: Restore<K>>(self: &Arc<Self>, work: &Arc<W>) {
        let mut requests = tokio::task::JoinSet::new();
        let mut round = 0_u32;
        let mut next_start = Instant::now();
        // When those that were refused have another try.
        let mut next_round = None::<Instant>;
        loop {
            let (at_once, every) = self.speed();
            let now = Instant::now();
            let mut wait_until = Some(next_start);
            if next_start <= now {
                let next = {
                    let mut state = self.state();
                    let probes = state.pauses.values().filter(|p| p.probing).count();
                    state.next(requests.len().saturating_sub(probes) < at_once)
                };
                wait_until = match next {
                    Next::Send(key, lane, probe) => {
                        next_start = now + every;
                        let (run, work) = (self.clone(), work.clone());
                        requests.spawn(async move { run.send(&*work, key, lane, probe).await });
                        continue;
                    }
                    Next::Wait(until) => until,
                };
                if requests.is_empty() && self.is_over() {
                    return;
                }
                if self.state().refused.is_empty() {
                    next_round = None;
                } else if next_round.is_some_and(|at| at <= now) {
                    next_round = None;
                    round += 1;
                    let mut state = self.state();
                    let refused = std::mem::take(&mut state.refused);
                    state.unsorted.extend(refused);
                    self.to_sort.notify_one();
                } else {
                    // The others are sent, or have to wait.
                    let wait = FIRST_PAUSE * 2_u32.pow(round.min(5));
                    let at = *next_round.get_or_insert(now + wait);
                    wait_until = Some(wait_until.map_or(at, |until| until.min(at)));
                }
            }
            let sleep = async {
                match wait_until {
                    Some(until) => tokio::time::sleep_until(until).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                () = sleep => {}
                Some(_) = requests.join_next() => {}
                () = self.to_send.notified() => {}
            }
        }
    }

    async fn send(
        &self,
        work: &impl Restore<K>,
        key: K,
        lane: Vec<Place>,
        probe: Option<Option<Place>>,
    ) {
        let places = work.places(&key).await;
        let by_the_scp = places == [Place::Scp];
        let at = self.state().admit(&key, probe.as_ref(), places);
        if let Some(at) = at {
            let (outcome, asked) = if by_the_scp {
                let sent = work.send(key.clone(), Place::Scp);
                let (outcome, named) = crate::delegated::sent_once(sent).await;
                (outcome, named.map_or(Place::Scp, Place::Nf))
            } else {
                (work.send(key.clone(), at.clone()).await, at.clone())
            };
            self.state().note(key, lane, probe, at, asked, outcome);
        }
        self.to_sort.notify_one();
    }

    /// How many at once, and the time between two.
    fn speed(&self) -> (usize, Duration) {
        let mut state = self.state();
        let mut per_second = self.pace.per_second;
        if let Some(until) = state.until {
            // A tenth of the time is left for the answers.
            let left = until
                .saturating_duration_since(Instant::now())
                .as_secs_f64()
                * 0.9;
            let needed = state.open.len() as f64 / left.max(0.001);
            let most = self.pace.per_second_at_most;
            if needed > most && !state.late_told {
                state.late_told = true;
                log::warn!(
                    "{} UEs cannot be restored at the UDM within the time that it named, at {most} \
                     a second",
                    state.open.len()
                );
            }
            per_second = needed.clamp(per_second, most);
        }
        let faster = per_second / self.pace.per_second;
        let at_once = (self.pace.at_once as f64 * faster).ceil() as usize;
        (at_once, Duration::from_secs_f64(1.0 / per_second))
    }

    /// Whether nobody is left, which ends the run.
    fn is_over(&self) -> bool {
        let mut state = self.state();
        if !state.open.is_empty() {
            return false;
        }
        let counts = state.counts;
        *state = State {
            counts,
            pause_told_at: state.pause_told_at,
            ..State::default()
        };
        log::info!(
            "The data of the UEs is restored at the UDM. Since the start of this NF: {} restored, \
             {} registered elsewhere later, {} given up",
            counts.restored,
            counts.outdated,
            counts.given_up
        );
        true
    }
}

#[cfg(test)]
#[path = "restoration_run_tests.rs"]
mod tests;
