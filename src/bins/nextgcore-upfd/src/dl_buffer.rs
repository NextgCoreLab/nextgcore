//! The downlink packets buffered under BUFF FARs (TS 29.244 §5.2.3.1), of every
//! session, under one lock; and the uplink ones that wait for a quota (§5.32.2).
//!
//! A lock of this module is taken last: nothing here takes one of the data plane's.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::os::unix::io::RawFd;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// A QoS flow under a FAR: the FAR ID and the QFI. The CP function is notified of the
/// first downlink packet "for each QoS flow for a given FAR (in 5GC)" (TS 29.244
/// §5.2.3.1, #2750).
pub type Flow = (u32, Option<u8>);

/// Where an uplink packet came from and goes to (#3626).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Uplink {
    /// The sender of the G-PDU.
    pub from: SocketAddr,
    pub tun_fd: RawFd,
}

struct Packet {
    /// The whole G-PDU, of an uplink packet.
    data: Arc<[u8]>,
    flow: Flow,
    /// When it came, or left an [`Extension`]: [`Limits::max_age`] counts from then.
    since: Instant,
    uplink: Option<Uplink>,
}

/// Extended buffering of a session, as the CP function wants it (#3241, TS 29.244
/// §5.2.4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extension {
    /// The BAR that asks for it.
    pub bar_id: u8,
    /// When it ends: `None` for an infinite DL Buffering Duration.
    pub until: Option<Instant>,
    /// The DL Buffering Suggested Packet Count.
    pub count: Option<u16>,
}

struct Extended {
    extension: Extension,
    /// The buffering FARs that it is for: those of its BAR.
    fars: Vec<u32>,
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
    /// The longest a packet is buffered, without [`Extension`].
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
    /// The session of each packet, oldest first.
    order: BTreeMap<u64, u64>,
    /// The session of each of them that [`Limits::max_age`] is for, by [`Packet::since`].
    aging: BTreeMap<(Instant, u64), u64>,
    /// By UP SEID.
    extended: HashMap<u64, Extended>,
    /// What all packets cost ([`cost`]).
    bytes: usize,
    /// By UP SEID.
    sessions: HashMap<u64, SessionBuffer>,
}

impl Inner {
    fn is_extended(&self, seid: u64, far_id: u32) -> bool {
        let extended = self.extended.get(&seid);
        extended.is_some_and(|e| e.fars.contains(&far_id))
    }

    /// Whether the age limit is for each packet of `seid`, after a change of its extension at
    /// `now`. One that the limit was not for has all of its time from now on (#4030): the UE is
    /// still to be paged for it.
    fn sort_out(&mut self, seid: u64, now: Instant) {
        let fars = self.extended.get(&seid).map_or(&[][..], |e| &e.fars);
        let packets = self.sessions.get_mut(&seid).into_iter();
        for (seq, packet) in packets.flat_map(|s| &mut s.packets) {
            let aging = (packet.since, *seq);
            if fars.contains(&packet.flow.0) {
                self.aging.remove(&aging);
            } else if !self.aging.contains_key(&aging) {
                packet.since = now;
                self.aging.insert((now, *seq), seid);
            }
        }
    }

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
        self.aging.remove(&(packet.since, seq));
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

    /// Buffer `pkt` of `flow` in session `seid`, which may hold `capacity` packets, or fewer
    /// if [`Extension::count`] says so.
    pub fn push(&self, seid: u64, flow: Flow, pkt: &[u8], capacity: usize, now: Instant) -> Pushed {
        self.insert(seid, flow, (pkt, None), capacity, now)
    }

    /// The same for the G-PDU of an uplink packet: under the same limits, and never reported.
    pub fn push_uplink(
        &self,
        seid: u64,
        far_id: u32,
        (gpdu, uplink): (&[u8], Uplink),
        capacity: usize,
        now: Instant,
    ) -> Pushed {
        self.insert(seid, (far_id, None), (gpdu, Some(uplink)), capacity, now)
    }

    fn insert(
        &self,
        seid: u64,
        flow: Flow,
        (pkt, uplink): (&[u8], Option<Uplink>),
        capacity: usize,
        now: Instant,
    ) -> Pushed {
        let mut inner = self.lock();
        let held = inner.sessions.get(&seid).map_or(0, |s| s.packets.len());
        let bytes = cost(pkt);
        let extended = inner.extended.get(&seid);
        let extended = extended.filter(|e| e.fars.contains(&flow.0));
        let count = extended.and_then(|e| e.extension.count);
        let capacity = count.map_or(capacity, |c| capacity.min(c.into()));
        let is_aging = extended.is_none();
        if held >= capacity || bytes > inner.limits.max_bytes {
            return Pushed::Full;
        }
        let mut evicted = 0;
        while inner.bytes + bytes > inner.limits.max_bytes {
            let Some((&seq, &owner)) = inner.order.first_key_value() else {
                break;
            };
            inner.remove(owner, seq);
            evicted += 1;
        }
        let seq = inner.next;
        inner.next += 1;
        inner.bytes += bytes;
        inner.order.insert(seq, seid);
        if is_aging {
            inner.aging.insert((now, seq), seid);
        }
        let session = inner.sessions.entry(seid).or_default();
        let data = pkt.into();
        let packet = Packet {
            data,
            flow,
            since: now,
            uplink,
        };
        session.packets.insert(seq, packet);
        session.flows.entry(flow).or_default().packets += 1;
        Pushed::Buffered { evicted }
    }

    /// Buffer the packets of the FARs `fars` of session `seid` as `extension` says, from now
    /// on and with no report. It takes the place of an earlier one.
    pub fn extend(&self, seid: u64, extension: Extension, fars: Vec<u32>, now: Instant) {
        let mut inner = self.lock();
        inner.extended.insert(seid, Extended { extension, fars });
        inner.sort_out(seid, now);
    }

    /// The extension that `seid` has.
    pub fn extension(&self, seid: u64) -> Option<Extension> {
        self.lock().extended.get(&seid).map(|e| e.extension)
    }

    /// The FARs of the BAR of `seid` that buffer are `fars` from `now` on. With the last one the
    /// extended buffering ends.
    pub fn extended_fars(&self, seid: u64, fars: Vec<u32>, now: Instant) {
        let mut inner = self.lock();
        let Some(extended) = inner.extended.get_mut(&seid) else {
            return;
        };
        let has_ended = fars.is_empty() && !extended.fars.is_empty();
        extended.fars = fars;
        if has_ended {
            inner.extended.remove(&seid);
        }
        inner.sort_out(seid, now);
    }

    /// End the extended buffering of `seid` at `now`. Its packets have the usual limits again,
    /// and the reports that it held back are due.
    pub fn end_extension(&self, seid: u64, now: Instant) {
        let mut inner = self.lock();
        let Some(extended) = inner.extended.remove(&seid) else {
            return;
        };
        if let Some(session) = inner.sessions.get_mut(&seid) {
            let held_back = |flow: &Flow, state: &FlowState| {
                extended.fars.contains(&flow.0) && state.pdr_id != 0
            };
            for (flow, state) in session.flows.iter_mut() {
                if held_back(flow, state) {
                    state.report = Report::Again(now);
                }
            }
        }
        inner.sort_out(seid, now);
    }

    /// Discard the packets older than [`Limits::max_age`] at `now`, and those whose
    /// [`Extension`] is over, with it: how many.
    pub fn expire(&self, now: Instant) -> usize {
        let mut inner = self.lock();
        let mut expired = 0;
        let is_over = |e: &Extended| e.extension.until.is_some_and(|until| until <= now);
        let over = inner.extended.extract_if(|_, e| is_over(e));
        for (seid, extended) in over.collect::<Vec<_>>() {
            let packets = inner.sessions.get(&seid).map(|s| &s.packets);
            let ended = packets.into_iter().flatten();
            let ended = ended.filter(|(_, p)| extended.fars.contains(&p.flow.0));
            for seq in ended.map(|(seq, _)| *seq).collect::<Vec<_>>() {
                inner.remove(seid, seq);
                expired += 1;
            }
        }
        while let Some((&(since, seq), &seid)) = inner.aging.first_key_value() {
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
    /// PDR it names, also if it has to be raised again. None is raised under an
    /// [`Extension`], until it is stopped.
    pub fn claim_report(&self, seid: u64, flow: Flow, pdr_id: u16) -> bool {
        let is_extended = self.lock().is_extended(seid, flow.0);
        self.with_flow(seid, flow, |state| {
            if is_extended {
                state.pdr_id = pdr_id;
                return false;
            }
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
        let mut inner = self.lock();
        let Inner {
            sessions, extended, ..
        } = &mut *inner;
        for (seid, session) in sessions.iter_mut() {
            let extended = extended.get(seid);
            for (flow, state) in session.flows.iter_mut() {
                if extended.is_some_and(|e| e.fars.contains(&flow.0)) {
                    continue;
                }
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
    pub fn regroup(&self, seid: u64, seq: u64, flow: Flow, now: Instant) {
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
            inner.sort_out(seid, now);
        }
    }

    /// The downlink packets of `seid` with their numbers, oldest first.
    pub fn peek(&self, seid: u64) -> Vec<(u64, Arc<[u8]>)> {
        let inner = self.lock();
        let packets = inner.sessions.get(&seid).map(|s| &s.packets);
        packets
            .into_iter()
            .flatten()
            .filter(|(_, p)| p.uplink.is_none())
            .map(|(seq, p)| (*seq, p.data.clone()))
            .collect()
    }

    /// The uplink packets of `seid` with their numbers, oldest first.
    pub fn peek_uplink(&self, seid: u64) -> Vec<(u64, Arc<[u8]>, Uplink)> {
        let inner = self.lock();
        let packets = inner.sessions.get(&seid).map(|s| &s.packets);
        packets
            .into_iter()
            .flatten()
            .filter_map(|(seq, p)| Some((*seq, p.data.clone(), p.uplink?)))
            .collect()
    }

    /// Discard the uplink packets of all sessions: how many there were.
    pub fn clear_uplink(&self) -> usize {
        let mut inner = self.lock();
        let of = |(seid, s): (&u64, &SessionBuffer)| {
            let uplink = s.packets.iter().filter(|(_, p)| p.uplink.is_some());
            uplink.map(|(seq, _)| (*seid, *seq)).collect::<Vec<_>>()
        };
        let all: Vec<_> = inner.sessions.iter().flat_map(of).collect();
        for (seid, seq) in &all {
            inner.remove(*seid, *seq);
        }
        all.len()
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
            inner.aging.remove(&(packet.since, *seq));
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

    /// #3626: the uplink packets are kept beside the others and leave without them, when the
    /// forwarding ends.
    #[test]
    fn uplink_packets_are_told_apart_3626() {
        let b = DlBuffers::default();
        let now = Instant::now();
        let from = "192.0.2.1:2152".parse().unwrap();
        let to = Uplink { from, tun_fd: 7 };
        b.push(1, A, &[1], 8, now);
        for seid in [1, 2] {
            b.push_uplink(seid, 20, (&[2], to), 8, now);
        }
        assert_eq!(b.peek(1).len(), 1);
        let [(_, data, uplink)] = &b.peek_uplink(1)[..] else {
            panic!("one uplink packet");
        };
        assert_eq!((&data[..], *uplink), (&[2][..], to));
        assert_eq!(b.clear_uplink(), 2);
        assert_eq!((b.len(1), b.len(2)), (1, 0));
        assert_eq!(b.bytes(), 1 + PACKET_OVERHEAD);
    }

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
            b.regroup(1, *seq, moved, now); // the packets of B
        }
        assert!(b.claim_report(1, moved, 7));
        assert!(!b.claim_report(1, B, 7), "no packet left");
    }

    /// #3241, TS 29.244 §5.2.4.2: under an extension a packet outlives the age limit and
    /// nothing is reported. At its end the packets go, and the next one is reported.
    #[test]
    fn a_duration_replaces_the_age_limit_3241() {
        let b = DlBuffers::default();
        let start = Instant::now();
        let at = |secs| start + Duration::from_secs(secs);
        let extension = |secs: Option<u64>, count| Extension {
            bar_id: 1,
            until: secs.map(at),
            count,
        };
        b.push(1, A, &[0; 9], 5, start);
        b.push(1, OTHER_FAR, &[0; 9], 5, start);
        b.push(2, A, &[0; 9], 5, start);
        assert!(b.claim_report(1, A, 7));
        b.report_lost(1, A, start);
        b.extend(1, extension(Some(600), None), vec![A.0], start);
        b.push(1, B, &[0; 9], 5, at(1));
        assert!(!b.claim_report(1, B, 7) && b.claim_report(1, OTHER_FAR, 7));
        assert_eq!(b.claim_lost_reports(at(100)), []);
        // The other FAR and the other session have the usual limit.
        assert_eq!(b.expire(at(599)), 2);
        assert_eq!((b.len(1), b.len(2)), (2, 0));
        assert_eq!(b.expire(at(600)), 2);
        assert_eq!((b.len(1), b.bytes()), (0, 0));
        b.push(1, A, &[0; 9], 5, at(601));
        assert!(b.claim_report(1, A, 7), "it has ended");
        assert_eq!(b.expire(at(700)), 1, "the usual limit again");

        // Infinite, but within the limits in packets and bytes.
        b.extend(1, extension(None, Some(3)), vec![A.0], at(700));
        let push = |capacity| b.push(1, A, &[0; 9], capacity, at(700));
        assert_eq!(push(1), Pushed::Buffered { evicted: 0 });
        assert_eq!(push(1), Pushed::Full, "the limit per session");
        assert_eq!(push(9), Pushed::Buffered { evicted: 0 });
        assert_eq!(push(9), Pushed::Buffered { evicted: 0 });
        assert_eq!(push(9), Pushed::Full, "the suggested count");
        assert_eq!(b.expire(at(1 << 30)), 0);
        let max_bytes = 3 * (PACKET_OVERHEAD + 9);
        let max_age = Duration::from_secs(60);
        b.set_limits(Limits { max_bytes, max_age });
        let other = b.push(2, A, &[0; 9], 9, at(701));
        assert_eq!(other, Pushed::Buffered { evicted: 1 });
        assert_eq!((b.len(1), b.len(2)), (2, 1));
    }

    /// It ends with the last FAR that buffers, or when the CP function says so. Before that
    /// it can wait for one.
    #[test]
    fn an_extension_ends_with_its_buffering_3241() {
        let b = DlBuffers::default();
        let start = Instant::now();
        let late = start + Duration::from_secs(100);
        let extension = Extension {
            bar_id: 1,
            until: Some(start + Duration::from_secs(600)),
            count: None,
        };
        let push = || b.push(1, A, &[0; 9], 5, start);
        b.extend(1, extension, vec![], start);
        push();
        b.extended_fars(1, vec![], start);
        b.extended_fars(1, vec![A.0], start);
        assert_eq!(b.expire(late), 0);
        // A packet that goes to a rule of another FAR leaves it.
        let (seq, _) = b.peek(1)[0];
        b.regroup(1, seq, OTHER_FAR, start);
        assert_eq!(b.expire(late), 1);
        push();
        b.extended_fars(1, vec![], start);
        b.extended_fars(1, vec![A.0], start);
        assert_eq!(b.expire(late), 1, "the parameters are deleted");
        b.extend(1, extension, vec![A.0], start);
        push();
        assert!(!b.claim_report(1, A, 7));
        b.end_extension(1, start);
        // What was held back is reported, once.
        assert_eq!(b.claim_lost_reports(start), [(1, A, 7)]);
        assert_eq!(b.claim_lost_reports(late), []);
        assert_eq!(b.expire(late), 1);
        b.extend(1, extension, vec![A.0], start);
        push();
        assert_eq!(b.clear(1), 1);
        push();
        assert_eq!(b.expire(late), 0, "dropping packets does not end it");
    }

    /// #4030: a packet that has waited for longer than the age limit is still there when the
    /// extension ends, for the UE to be paged, and has the usual limit from then on. The packets
    /// that never were under it have it from their arrival, and go before it.
    #[test]
    fn a_packet_outlives_the_end_of_its_extension_4030() {
        let start = Instant::now();
        let at = |secs| start + Duration::from_secs(secs);
        let extension = Extension {
            bar_id: 1,
            until: Some(at(600)),
            count: None,
        };
        type End = fn(&DlBuffers, Instant);
        let ends: [(&str, End); 4] = [
            ("stopped", |b, now| b.end_extension(1, now)),
            ("no FAR", |b, now| b.extended_fars(1, vec![], now)),
            ("another FAR", |b, now| {
                b.regroup(1, b.peek(1)[0].0, OTHER_FAR, now)
            }),
            ("for another FAR", |b, now| {
                let extension = b.extension(1).expect("one");
                b.extend(1, extension, vec![OTHER_FAR.0], now)
            }),
        ];
        for (how, end) in ends {
            let b = DlBuffers::default();
            b.extend(1, extension, vec![A.0], start);
            b.push(1, A, &[0; 9], 5, start);
            b.push(2, A, &[0; 9], 5, at(50));
            end(&b, at(98));
            assert_eq!(b.expire(at(99)), 0, "{how}");
            assert_eq!(b.expire(at(111)), 1, "{how}: the younger one");
            assert_eq!((b.len(1), b.len(2)), (1, 0), "{how}");
            // A change that does not concern it gives it no more time.
            b.extended_fars(1, vec![9], at(120));
            assert_eq!(b.expire(at(158)), 0, "{how}");
            assert_eq!(b.expire(at(159)), 1, "{how}");
            assert_eq!((b.bytes(), b.lock().aging.len()), (0, 0), "{how}");
        }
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
