//! The run in which an NF gives a UDM the data of its UEs again (TS 23.527 §6.7.2 step 6,
//! #3567): paced, so that "high processing/signalling load due to resynchronization traffic"
//! is avoided, and without an end while the UDM cannot answer.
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
    /// Restored, or there is nothing to restore any more.
    Done,
    /// Another NF registered the UE later: no error, and not tried again.
    Outdated,
    /// No answer, or the UDM cannot serve anybody now. With the time that it asks to wait.
    Busy(Option<Duration>),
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

/// The tries of a UE so far, and [`State::served`] at the last one.
#[derive(Clone, Copy, Default)]
struct Tries {
    count: u8,
    served: u64,
    /// It waits because of a failure that is not the UDM's for all.
    failed: bool,
    /// The last request had no answer, or one that is about the UDM.
    unanswered: bool,
}

struct State<K> {
    /// Those whose turn comes, in this order.
    queue: VecDeque<K>,
    /// Those that were refused, for the next round.
    refused: Vec<K>,
    /// All of them. One that is not here is not wanted any more.
    open: HashMap<K, Tries>,
    /// How many answers about their UE the UDM has given.
    served: u64,
    /// How many UEs wait after an [`Outcome::Failed`].
    failing: usize,
    /// Those that are sent now, and those of them that were added again meanwhile.
    sent: HashSet<K>,
    again: HashSet<K>,
    running: bool,
    /// When all has to be done.
    until: Option<Instant>,
    late_told: bool,
    /// Nobody is started before; and how long the last pause was.
    paused_until: Option<Instant>,
    pause: Duration,
    /// The log has a warning of this pause, and when the last one was written: one a minute at
    /// most, as each UE of a UDM that is down can make a short pause.
    pause_told: bool,
    pause_told_at: Option<Instant>,
    counts: Counts,
}

impl<K> Default for State<K> {
    fn default() -> Self {
        Self {
            queue: VecDeque::new(),
            refused: Vec::new(),
            open: HashMap::new(),
            served: 0,
            failing: 0,
            sent: HashSet::new(),
            again: HashSet::new(),
            running: false,
            until: None,
            late_told: false,
            paused_until: None,
            pause: Duration::ZERO,
            pause_told: false,
            pause_told_at: None,
            counts: Counts::default(),
        }
    }
}

impl<K: Eq + Hash> State<K> {
    /// Nobody is sent for `wait`, or for twice the last pause.
    fn pause(&mut self, wait: Option<Duration>) {
        let now = Instant::now();
        // Several requests that were under way together make one pause.
        if self.paused_until.is_some_and(|until| until > now) {
            return;
        }
        let told_lately = |at: Instant| now - at < LONGEST_PAUSE;
        if !self.pause_told && !self.pause_told_at.is_some_and(told_lately) {
            self.pause_told = true;
            self.pause_told_at = Some(now);
            log::warn!(
                "The UDM cannot take the restored data of the UEs now: {} wait",
                self.open.len()
            );
        }
        self.pause = (self.pause * 2).clamp(FIRST_PAUSE, LONGEST_PAUSE);
        let wait = wait.map_or(self.pause, |wait| {
            wait.clamp(FIRST_PAUSE, 60 * LONGEST_PAUSE)
        });
        self.paused_until = Some(now + wait);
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
}

/// One run at a time for an NF: more UEs are added to the one that is under way.
pub struct Run<K> {
    pace: Pace,
    state: Mutex<State<K>>,
    /// UEs were added.
    added: tokio::sync::Notify,
}

impl<K: Clone + Eq + Hash + Send + 'static> Run<K> {
    pub fn new(pace: Pace) -> Arc<Self> {
        Arc::new(Self {
            pace,
            state: Mutex::default(),
            added: tokio::sync::Notify::new(),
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

    /// `key` needs no restoration any more: its UE registered by itself, or left.
    pub fn forget(&self, key: &K) {
        let mut state = self.state();
        state.close(key);
        state.again.remove(key);
    }

    /// Restore `keys` with `send`, all of them before `within` has passed if there is one. A
    /// key that waits already is there once. A single UE does not wait for a random start.
    ///
    /// A run that is under way goes on with the `send` that it was started with.
    pub fn add<F, S>(
        self: &Arc<Self>,
        keys: impl IntoIterator<Item = K>,
        within: Option<Duration>,
        send: S,
    ) where
        S: Fn(K) -> F + Send + Sync + 'static,
        F: Future<Output = Outcome> + Send + 'static,
    {
        let mut state = self.state();
        for key in keys {
            let known = state.open.contains_key(&key);
            state.open.entry(key.clone()).or_default().count = 0;
            if state.sent.contains(&key) {
                state.again.insert(key);
            } else if known {
                if let Some(at) = state.refused.iter().position(|other| *other == key) {
                    state.refused.swap_remove(at);
                    state.queue.push_back(key);
                }
            } else if state.paused_until.is_some() {
                // One is tried at a time now. Those without an answer can be many.
                state.queue.push_front(key);
            } else {
                state.queue.push_back(key);
            }
        }
        if let Some(until) = within.map(|within| Instant::now() + within) {
            state.until = Some(state.until.map_or(until, |other| other.min(until)));
            state.late_told = false;
        }
        if state.running {
            self.added.notify_one();
            return;
        }
        if state.open.is_empty() {
            return;
        }
        state.running = true;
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
            tokio::time::sleep_until(start).await;
            run.work_off(Arc::new(send)).await;
        });
    }

    async fn work_off<F, S>(self: Arc<Self>, send: Arc<S>)
    where
        S: Fn(K) -> F + Send + Sync + 'static,
        F: Future<Output = Outcome> + Send + 'static,
    {
        let mut requests = tokio::task::JoinSet::new();
        let mut round = 0_u32;
        let mut next_start = Instant::now();
        loop {
            let (at_once, every, paused_until) = self.speed();
            // After a pause one request shows whether the UDM is back.
            let at_once = if paused_until.is_some() { 1 } else { at_once };
            if requests.len() >= at_once {
                requests.join_next().await;
                continue;
            }
            let start = paused_until.map_or(next_start, |until| until.max(next_start));
            if start > Instant::now() {
                tokio::select! {
                    () = tokio::time::sleep_until(start) => {}
                    Some(_) = requests.join_next() => {}
                }
                continue;
            }
            if let Some(key) = self.next() {
                next_start = Instant::now() + every;
                let (run, send) = (self.clone(), send.clone());
                requests.spawn(async move {
                    let outcome = send(key.clone()).await;
                    run.note(key, outcome);
                });
                continue;
            }
            if requests.join_next().await.is_some() {
                continue;
            }
            if self.is_over() {
                return;
            }
            // Those that were refused have another try after a while.
            let wait = FIRST_PAUSE * 2_u32.pow(round.min(5));
            tokio::select! {
                () = tokio::time::sleep(wait) => {
                    round += 1;
                    self.try_the_refused_again();
                }
                () = self.added.notified() => {}
            }
        }
    }

    /// How many at once, the time between two, and until when nobody is started.
    fn speed(&self) -> (usize, Duration, Option<Instant>) {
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
        let every = Duration::from_secs_f64(1.0 / per_second);
        (at_once, every, state.paused_until)
    }

    fn next(&self) -> Option<K> {
        let mut state = self.state();
        while let Some(key) = state.queue.pop_front() {
            if state.open.contains_key(&key) && !state.sent.contains(&key) {
                state.sent.insert(key.clone());
                return Some(key);
            }
        }
        None
    }

    fn note(&self, key: K, outcome: Outcome) {
        let mut state = self.state();
        state.sent.remove(&key);
        let again = state.again.remove(&key);
        let served = state.served;
        // No answer for this UE again, while others were served: that is no reason for them
        // to wait. Its UDM may be another one than theirs.
        let is_alone = outcome == Outcome::Busy(None)
            && state
                .open
                .get(&key)
                .is_some_and(|tries| tries.unanswered && served > tries.served);
        if let (Outcome::Busy(wait), false) = (outcome, is_alone) {
            state.pause(wait);
            if let Some(tries) = state.open.get_mut(&key) {
                tries.unanswered = true;
                tries.served = served;
                // Another one is the next to be tried.
                state.queue.push_back(key);
            }
            return;
        }
        // An answer to a request from before the pause does not end it.
        let is_over = |until: Instant| until <= Instant::now();
        if !is_alone && state.paused_until.is_some_and(is_over) {
            state.paused_until = None;
            state.pause = Duration::ZERO;
            if std::mem::take(&mut state.pause_told) {
                log::info!("The UDM answers again: {} UEs are left", state.open.len());
            }
        }
        let Some(tries) = state.open.get_mut(&key) else {
            return;
        };
        let outcome = match is_alone {
            true => Outcome::Failed,
            false => outcome,
        };
        let failed = outcome == Outcome::Failed;
        let before = std::mem::replace(&mut tries.failed, failed);
        if outcome == Outcome::Refused || (failed && !is_alone && served > tries.served) {
            tries.count += 1;
        }
        tries.served = served;
        let last = tries.count >= TRIES;
        if failed && !before {
            state.failing += 1;
            if state.failing == 1 {
                log::warn!(
                    "The UDM fails for a UE: it waits, and is tried again until it is served"
                );
            }
        } else if before && !failed {
            state.failing -= 1;
            state.failure_ended();
        }
        if !failed {
            state.served += 1;
        }
        // Another loss, after this request was made.
        if again {
            state.queue.push_back(key);
            return;
        }
        match outcome {
            Outcome::Refused | Outcome::Failed if !last => {
                state.refused.push(key);
                return;
            }
            Outcome::Refused | Outcome::Failed => state.counts.given_up += 1,
            Outcome::Outdated => state.counts.outdated += 1,
            Outcome::Done | Outcome::Busy(_) => state.counts.restored += 1,
        }
        state.close(&key);
    }

    fn try_the_refused_again(&self) {
        let mut state = self.state();
        let refused = std::mem::take(&mut state.refused);
        state.queue.extend(refused);
    }

    /// Whether nobody is left, which ends the run.
    fn is_over(&self) -> bool {
        let mut state = self.state();
        if !state.queue.is_empty() || !state.refused.is_empty() {
            return false;
        }
        state.running = false;
        state.until = None;
        let counts = state.counts;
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
