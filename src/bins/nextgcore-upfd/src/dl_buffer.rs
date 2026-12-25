//! The downlink packets buffered under BUFF FARs (TS 29.244 §5.2.3.1), of every
//! session, under one lock.
//!
//! A lock of this module is taken last: nothing here takes one of the data plane's.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// A QoS flow under a FAR: the FAR ID and the QFI. The CP function is notified of the
/// first downlink packet "for each QoS flow for a given FAR (in 5GC)" (TS 29.244
/// §5.2.3.1, #2750).
pub type Flow = (u32, Option<u8>);

struct Packet {
    data: Arc<[u8]>,
    flow: Flow,
}

/// Counted for each buffered packet beside its own bytes, for what is kept about it: a
/// flood of small packets must not take much more memory than the limit says.
pub const PACKET_OVERHEAD: usize = 256;

fn cost(pkt: &[u8]) -> usize {
    pkt.len() + PACKET_OVERHEAD
}

/// The limits over all sessions (#2751).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The most bytes buffered, with [`PACKET_OVERHEAD`] for each packet.
    pub max_bytes: usize,
    /// The longest a packet is buffered.
    pub max_age: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_bytes: 256 << 20,
            max_age: Duration::from_secs(60),
        }
    }
}

/// What became of a packet given to [`DlBuffers::push`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pushed {
    /// Its session holds as many as it may (TS 23.501 §5.8.3): not taken.
    Full,
    /// Buffered, after `evicted` older packets of any session were discarded to stay
    /// within [`Limits::max_bytes`].
    Buffered { evicted: usize },
}

/// Where the Downlink Data Report of a buffering episode is.
#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum Report {
    /// Not raised.
    #[default]
    Owed,
    /// On its way, or delivered.
    Raised,
    /// It was lost: to be raised again then (#2749).
    Again(Instant),
}

/// The wait before a lost report is raised again: this, doubled with each loss in a
/// row up to [`MAX_REPORT_BACKOFF`].
const REPORT_BACKOFF: Duration = Duration::from_secs(2);
const MAX_REPORT_BACKOFF: Duration = Duration::from_secs(60);

#[derive(Default)]
struct FlowState {
    /// How many of its packets are buffered; never 0.
    packets: usize,
    report: Report,
    /// How often in a row the report was lost.
    losses: u32,
    /// The PDR it names.
    pdr_id: u16,
}

/// The packets of one session.
#[derive(Default)]
struct SessionBuffer {
    /// By the order they came in.
    packets: BTreeMap<u64, Packet>,
    flows: HashMap<Flow, FlowState>,
}

impl SessionBuffer {
    fn leave(&mut self, flow: Flow) {
        if let Some(state) = self.flows.get_mut(&flow) {
            state.packets -= 1;
            if state.packets == 0 {
                self.flows.remove(&flow);
            }
        }
    }
}

#[derive(Default)]
struct Inner {
    limits: Limits,
    /// Given to the next packet.
    next: u64,
    /// The session of each packet and when it came, oldest first.
    order: BTreeMap<u64, (u64, Instant)>,
    /// What all packets cost ([`cost`]).
    bytes: usize,
    /// By UP SEID.
    sessions: HashMap<u64, SessionBuffer>,
}

impl Inner {
    fn remove(&mut self, seid: u64, seq: u64) -> bool {
        let Some(session) = self.sessions.get_mut(&seid) else {
            return false;
        };
        let Some(packet) = session.packets.remove(&seq) else {
            return false;
        };
        session.leave(packet.flow);
        if session.packets.is_empty() {
            self.sessions.remove(&seid);
        }
        self.order.remove(&seq);
        self.bytes -= cost(&packet.data);
        true
    }
}

/// The buffered downlink packets of all sessions.
#[derive(Default)]
pub struct DlBuffers {
    inner: Mutex<Inner>,
}

impl DlBuffers {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Set the limits, before the first packet.
    pub fn set_limits(&self, limits: Limits) {
        self.lock().limits = limits;
    }

    /// Buffer `pkt` of `flow` in session `seid`, which may hold `capacity` packets.
    pub fn push(&self, seid: u64, flow: Flow, pkt: &[u8], capacity: usize, now: Instant) -> Pushed {
        let mut inner = self.lock();
        let held = inner.sessions.get(&seid).map_or(0, |s| s.packets.len());
        let bytes = cost(pkt);
        if held >= capacity || bytes > inner.limits.max_bytes {
            return Pushed::Full;
        }
        let mut evicted = 0;
        while inner.bytes + bytes > inner.limits.max_bytes {
            let Some((&seq, &(owner, _))) = inner.order.first_key_value() else {
                break;
            };
            inner.remove(owner, seq);
            evicted += 1;
        }
        let seq = inner.next;
        inner.next += 1;
        inner.bytes += bytes;
        inner.order.insert(seq, (seid, now));
        let session = inner.sessions.entry(seid).or_default();
        let data = pkt.into();
        session.packets.insert(seq, Packet { data, flow });
        session.flows.entry(flow).or_default().packets += 1;
        Pushed::Buffered { evicted }
    }

    /// Discard the packets older than [`Limits::max_age`] at `now`: how many.
    pub fn expire(&self, now: Instant) -> usize {
        let mut inner = self.lock();
        let mut expired = 0;
        while let Some((&seq, &(seid, since))) = inner.order.first_key_value() {
            if now.saturating_duration_since(since) <= inner.limits.max_age {
                break;
            }
            inner.remove(seid, seq);
            expired += 1;
        }
        expired
    }

    /// The bytes buffered over all sessions, with [`PACKET_OVERHEAD`] for each packet.
    pub fn bytes(&self) -> usize {
        self.lock().bytes
    }

    /// Whether the caller is to raise the Downlink Data Report of `flow`: it has
    /// packets buffered, and this episode's report was not raised yet. An episode ends
    /// with the flow's last buffered packet, or with [`Self::rearm`]. `pdr_id` is the
    /// PDR it names, also if it has to be raised again.
    pub fn claim_report(&self, seid: u64, flow: Flow, pdr_id: u16) -> bool {
        self.with_flow(seid, flow, |state| {
            let owed = state.report == Report::Owed;
            if owed {
                state.report = Report::Raised;
                state.pdr_id = pdr_id;
            }
            owed
        })
        .unwrap_or(false)
    }

    /// The report of `flow` did not reach the CP function: while its packets are
    /// buffered it is raised again after a back-off (#2749).
    pub fn report_lost(&self, seid: u64, flow: Flow, now: Instant) {
        self.with_flow(seid, flow, |state| {
            // Not when its FAR asked for a report anew since.
            if state.report == Report::Raised {
                let wait = REPORT_BACKOFF * 2u32.pow(state.losses.min(8));
                state.losses += 1;
                state.report = Report::Again(now + wait.min(MAX_REPORT_BACKOFF));
            }
        });
    }

    /// The CP function accepted the report of `flow`.
    pub fn report_delivered(&self, seid: u64, flow: Flow) {
        self.with_flow(seid, flow, |state| state.losses = 0);
    }

    /// The lost reports whose back-off is over, by UP SEID, flow and PDR: the caller
    /// raises them.
    pub fn claim_lost_reports(&self, now: Instant) -> Vec<(u64, Flow, u16)> {
        let mut due = Vec::new();
        for (seid, session) in self.lock().sessions.iter_mut() {
            for (flow, state) in session.flows.iter_mut() {
                if matches!(state.report, Report::Again(at) if at <= now) {
                    state.report = Report::Raised;
                    due.push((*seid, *flow, state.pdr_id));
                }
            }
        }
        due
    }

    fn with_flow<R>(
        &self,
        seid: u64,
        flow: Flow,
        f: impl FnOnce(&mut FlowState) -> R,
    ) -> Option<R> {
        let mut inner = self.lock();
        inner.sessions.get_mut(&seid)?.flows.get_mut(&flow).map(f)
    }

    /// Start a new episode for the flows of FAR `far_id` (#1629 review): "When
    /// instructed to buffer and notify the CP function about the arrival of a DL
    /// packet, the UP function shall notify the CP function" (TS 29.244 §5.2.3.1), so
    /// an Apply Action of BUFF with NOCP asks for a report again, also for packets
    /// buffered before it (#1631).
    pub fn rearm(&self, seid: u64, far_id: u32) {
        if let Some(session) = self.lock().sessions.get_mut(&seid) {
            for (flow, state) in session.flows.iter_mut() {
                if flow.0 == far_id {
                    state.report = Report::Owed;
                    state.losses = 0;
                }
            }
        }
    }

    /// Packet `seq` now belongs to `flow`: its rules changed while it was buffered.
    pub fn regroup(&self, seid: u64, seq: u64, flow: Flow) {
        let mut inner = self.lock();
        let Some(session) = inner.sessions.get_mut(&seid) else {
            return;
        };
        let Some(packet) = session.packets.get_mut(&seq) else {
            return;
        };
        let old = std::mem::replace(&mut packet.flow, flow);
        if old != flow {
            session.flows.entry(flow).or_default().packets += 1;
            session.leave(old);
        }
    }

    /// The packets of `seid` with their numbers, oldest first.
    pub fn peek(&self, seid: u64) -> Vec<(u64, Arc<[u8]>)> {
        let inner = self.lock();
        let packets = inner.sessions.get(&seid).map(|s| &s.packets);
        packets
            .into_iter()
            .flatten()
            .map(|(seq, p)| (*seq, p.data.clone()))
            .collect()
    }

    /// Take packet `seq` of `seid` out, for the one caller that gets `true`.
    pub fn take(&self, seid: u64, seq: u64) -> bool {
        self.lock().remove(seid, seq)
    }

    /// Discard the packets of `seid`: how many there were.
    pub fn clear(&self, seid: u64) -> usize {
        let mut inner = self.lock();
        let Some(session) = inner.sessions.remove(&seid) else {
            return 0;
        };
        for (seq, packet) in &session.packets {
            inner.order.remove(seq);
            inner.bytes -= cost(&packet.data);
        }
        session.packets.len()
    }

    /// How many packets `seid` has buffered.
    pub fn len(&self, seid: u64) -> usize {
        let inner = self.lock();
        inner.sessions.get(&seid).map_or(0, |s| s.packets.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Flow = (2, Some(1));
    const B: Flow = (2, Some(5));
    const OTHER_FAR: Flow = (3, Some(1));

    #[test]
    fn packets_are_kept_in_order_and_taken_once() {
        let b = DlBuffers::default();
        let now = Instant::now();
        b.push(1, A, &[1, 2, 3], 2, now);
        b.push(1, A, &[4, 5, 6], 2, now);
        assert_eq!(b.push(1, A, &[7], 2, now), Pushed::Full);
        b.push(2, A, &[9], 2, now);
        let pkts = b.peek(1);
        assert_eq!(pkts.len(), 2);
        assert_eq!(&pkts[0].1[..], [1, 2, 3], "oldest first");
        for (seq, _) in &pkts {
            assert!(b.take(1, *seq));
            assert!(!b.take(1, *seq), "once");
        }
        assert_eq!((b.len(1), b.len(2)), (0, 1));
        assert_eq!(b.clear(2), 1);
        assert_eq!(b.bytes(), 0);
    }

    /// **#2750** (TS 29.244 §5.2.3.1): one report for each QoS flow of a FAR in an
    /// episode, which ends with the flow's last packet or a new instruction for its FAR.
    #[test]
    fn each_flow_of_a_far_has_its_own_episode_2750() {
        let b = DlBuffers::default();
        let now = Instant::now();
        assert!(!b.claim_report(1, A, 7), "nothing buffered");
        for flow in [A, B, OTHER_FAR] {
            b.push(1, flow, &[1], 8, now);
            assert!(b.claim_report(1, flow, 7), "{flow:?}: its first packet");
            b.push(1, flow, &[2], 8, now);
            assert!(!b.claim_report(1, flow, 7), "{flow:?}: a repeat");
        }
        b.rearm(1, 2);
        assert!(b.claim_report(1, A, 7) && b.claim_report(1, B, 7));
        assert!(!b.claim_report(1, OTHER_FAR, 7), "not that FAR");

        for (seq, _) in &b.peek(1)[..2] {
            b.take(1, *seq); // the packets of A
        }
        b.push(1, A, &[3], 8, now);
        assert!(b.claim_report(1, A, 7), "its buffer was empty");
        assert!(!b.claim_report(1, B, 7));

        // Moved to another FAR, where nothing was reported.
        let moved: Flow = (4, Some(5));
        for (seq, _) in &b.peek(1)[..2] {
            b.regroup(1, *seq, moved); // the packets of B
        }
        assert!(b.claim_report(1, moved, 7));
        assert!(!b.claim_report(1, B, 7), "no packet left");
    }

    /// **#2749**: a lost report is due again after a back-off that doubles with each
    /// loss, once, and only while a packet of its flow is buffered.
    #[test]
    fn a_lost_report_is_due_again_2749() {
        let b = DlBuffers::default();
        let now = Instant::now();
        b.push(1, A, &[1], 8, now);
        assert!(b.claim_report(1, A, 7));
        for wait in [2, 4, 8, 16, 32, 60, 60] {
            let wait = Duration::from_secs(wait);
            b.report_lost(1, A, now);
            assert!(!b.claim_report(1, A, 7), "a packet does not cut it short");
            let early = now + wait - Duration::from_millis(1);
            assert!(b.claim_lost_reports(early).is_empty(), "{wait:?}");
            assert_eq!(b.claim_lost_reports(now + wait), [(1, A, 7)]);
            assert!(b.claim_lost_reports(now + wait).is_empty(), "once");
        }
        b.report_delivered(1, A);
        b.report_lost(1, A, now);
        assert_eq!(b.claim_lost_reports(now + REPORT_BACKOFF).len(), 1);

        b.report_lost(1, A, now);
        b.take(1, b.peek(1)[0].0);
        assert!(b.claim_lost_reports(now + MAX_REPORT_BACKOFF).is_empty());
    }

    /// **#2751**: over the limit for all sessions the oldest packets go first, whosever
    /// they are, and a packet is not kept longer than the age limit.
    #[test]
    fn the_buffer_is_limited_in_bytes_and_age_2751() {
        let b = DlBuffers::default();
        let one = cost(&[0; 100]);
        let max_age = Duration::from_secs(60);
        b.set_limits(Limits {
            max_bytes: 3 * one,
            max_age,
        });
        let start = Instant::now();
        let at = |secs| start + Duration::from_secs(secs);
        for (n, seid) in [1, 2, 2].into_iter().enumerate() {
            let got = b.push(seid, A, &[0; 100], 8, at(n as u64));
            assert_eq!(got, Pushed::Buffered { evicted: 0 });
        }
        assert_eq!(b.bytes(), 3 * one);
        assert!(b.claim_report(1, A, 7));

        let got = b.push(3, A, &[0; 100], 8, at(3));
        assert_eq!(got, Pushed::Buffered { evicted: 1 });
        assert_eq!((b.len(1), b.len(2), b.len(3)), (0, 2, 1), "the oldest went");
        let got = b.push(3, A, &[0; 101], 8, at(4));
        assert_eq!(got, Pushed::Buffered { evicted: 2 });
        assert_eq!(b.bytes(), 2 * one + 1);
        let huge = vec![0; 3 * one];
        assert_eq!(b.push(3, A, &huge, 8, at(4)), Pushed::Full);
        assert_eq!(b.len(3), 2, "nothing was evicted for it");

        assert_eq!(b.expire(at(63)), 0);
        assert_eq!(b.expire(at(64)), 1);
        assert_eq!(b.expire(at(65)), 1);
        assert_eq!(b.bytes(), 0);
        // The episode of a session whose packets are all gone has ended.
        b.push(1, A, &[1], 8, at(66));
        assert!(b.claim_report(1, A, 7));
    }
}
