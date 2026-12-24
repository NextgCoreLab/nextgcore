//! The downlink packets buffered under BUFF FARs (TS 29.244 §5.2.3.1), of every
//! session, under one lock.
//!
//! A lock of this module is taken last: nothing here takes one of the data plane's.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};

/// A QoS flow under a FAR: the FAR ID and the QFI. The CP function is notified of the
/// first downlink packet "for each QoS flow for a given FAR (in 5GC)" (TS 29.244
/// §5.2.3.1, #2750).
pub type Flow = (u32, Option<u8>);

struct Packet {
    data: Arc<[u8]>,
    flow: Flow,
}

#[derive(Default)]
struct FlowState {
    /// How many of its packets are buffered; never 0.
    packets: usize,
    /// The Downlink Data Report of this buffering episode was raised.
    reported: bool,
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
    /// Given to the next packet.
    next: u64,
    /// By UP SEID.
    sessions: HashMap<u64, SessionBuffer>,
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

    /// Buffer `pkt` of `flow` in session `seid`. `false`: the session already holds
    /// `capacity` packets, and it is not taken (TS 23.501 §5.8.3).
    pub fn push(&self, seid: u64, flow: Flow, pkt: &[u8], capacity: usize) -> bool {
        let mut inner = self.lock();
        let seq = inner.next;
        let held = inner.sessions.get(&seid).map_or(0, |s| s.packets.len());
        if held >= capacity {
            return false;
        }
        inner.next += 1;
        let session = inner.sessions.entry(seid).or_default();
        let data = pkt.into();
        session.packets.insert(seq, Packet { data, flow });
        session.flows.entry(flow).or_default().packets += 1;
        true
    }

    /// Whether the caller is to raise the Downlink Data Report of `flow`: it has
    /// packets buffered, and this episode's report was not raised yet. An episode ends
    /// with the flow's last buffered packet, or with [`Self::rearm`].
    pub fn claim_report(&self, seid: u64, flow: Flow) -> bool {
        let mut inner = self.lock();
        let session = inner.sessions.get_mut(&seid);
        session
            .and_then(|s| s.flows.get_mut(&flow))
            .is_some_and(|state| !std::mem::replace(&mut state.reported, true))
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
                    state.reported = false;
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
        let mut inner = self.lock();
        let Some(session) = inner.sessions.get_mut(&seid) else {
            return false;
        };
        let Some(packet) = session.packets.remove(&seq) else {
            return false;
        };
        session.leave(packet.flow);
        if session.packets.is_empty() {
            inner.sessions.remove(&seid);
        }
        true
    }

    /// Discard the packets of `seid`: how many there were.
    pub fn clear(&self, seid: u64) -> usize {
        let session = self.lock().sessions.remove(&seid);
        session.map_or(0, |s| s.packets.len())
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
        assert!(b.push(1, A, &[1, 2, 3], 2));
        assert!(b.push(1, A, &[4, 5, 6], 2));
        assert!(!b.push(1, A, &[7], 2), "full");
        assert!(b.push(2, A, &[9], 2), "another session's");
        let pkts = b.peek(1);
        assert_eq!(pkts.len(), 2);
        assert_eq!(&pkts[0].1[..], [1, 2, 3], "oldest first");
        for (seq, _) in &pkts {
            assert!(b.take(1, *seq));
            assert!(!b.take(1, *seq), "once");
        }
        assert_eq!((b.len(1), b.len(2)), (0, 1));
        assert_eq!(b.clear(2), 1);
    }

    /// **#2750** (TS 29.244 §5.2.3.1): one report for each QoS flow of a FAR in an
    /// episode, which ends with the flow's last packet or a new instruction for its FAR.
    #[test]
    fn each_flow_of_a_far_has_its_own_episode_2750() {
        let b = DlBuffers::default();
        assert!(!b.claim_report(1, A), "nothing buffered");
        for flow in [A, B, OTHER_FAR] {
            b.push(1, flow, &[1], 8);
            assert!(b.claim_report(1, flow), "{flow:?}: its first packet");
            b.push(1, flow, &[2], 8);
            assert!(!b.claim_report(1, flow), "{flow:?}: a repeat");
        }
        b.rearm(1, 2);
        assert!(b.claim_report(1, A) && b.claim_report(1, B));
        assert!(!b.claim_report(1, OTHER_FAR), "not that FAR");

        for (seq, _) in &b.peek(1)[..2] {
            b.take(1, *seq); // the packets of A
        }
        b.push(1, A, &[3], 8);
        assert!(b.claim_report(1, A), "its buffer was empty");
        assert!(!b.claim_report(1, B));

        // Moved to another FAR, where nothing was reported.
        let moved: Flow = (4, Some(5));
        for (seq, _) in &b.peek(1)[..2] {
            b.regroup(1, *seq, moved); // the packets of B
        }
        assert!(b.claim_report(1, moved));
        assert!(!b.claim_report(1, B), "no packet left");
    }
}
