//! The downlink packets buffered under BUFF FARs (TS 29.244 §5.2.3.1), of every
//! session, under one lock.
//!
//! A lock of this module is taken last: nothing here takes one of the data plane's.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};

/// The packets of one session, by the order they came in.
#[derive(Default)]
struct SessionBuffer {
    packets: BTreeMap<u64, Arc<[u8]>>,
    /// The Downlink Data Report of this buffering episode was raised.
    reported: bool,
}

#[derive(Default)]
struct Inner {
    /// Given to the next packet.
    next: u64,
    /// By UP SEID.
    sessions: HashMap<u64, SessionBuffer>,
}

/// What became of a packet given to [`DlBuffers::push`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pushed {
    /// Its session's buffer is full (TS 23.501 §5.8.3): not taken.
    Full,
    /// Buffered; `first` when it is the first of an episode, which is reported.
    Buffered { first: bool },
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

    /// Buffer `pkt` of session `seid`, which may hold `capacity` packets.
    pub fn push(&self, seid: u64, pkt: &[u8], capacity: usize) -> Pushed {
        let mut inner = self.lock();
        let seq = inner.next;
        let session = inner.sessions.entry(seid).or_default();
        if session.packets.len() >= capacity {
            return Pushed::Full;
        }
        session.packets.insert(seq, pkt.into());
        let first = !std::mem::replace(&mut session.reported, true);
        inner.next += 1;
        Pushed::Buffered { first }
    }

    /// Start a new buffering episode (#1629 review): the next buffered packet raises a
    /// Downlink Data Report again. TS 29.244 §5.2.3.1: "When instructed to buffer and
    /// notify the CP function about the arrival of a DL packet, the UP function shall
    /// notify the CP function, when it receives a first downlink packet", so a Session
    /// Modification that gives that instruction (a FAR set to BUFF with NOCP) makes
    /// the next packet a first one. Packets already buffered stay buffered.
    pub fn rearm(&self, seid: u64) {
        if let Some(session) = self.lock().sessions.get_mut(&seid) {
            session.reported = false;
        }
    }

    /// Whether the packets already buffered are to be reported now (#1631, #1635
    /// review m3): after a [`Self::rearm`], a non-empty buffer starts the new episode,
    /// so it takes the episode's one report.
    pub fn claim_backlog(&self, seid: u64) -> bool {
        self.lock().sessions.get_mut(&seid).is_some_and(|session| {
            !session.packets.is_empty() && !std::mem::replace(&mut session.reported, true)
        })
    }

    /// The packets of `seid` with their numbers, oldest first.
    pub fn peek(&self, seid: u64) -> Vec<(u64, Arc<[u8]>)> {
        let inner = self.lock();
        let packets = inner.sessions.get(&seid).map(|s| &s.packets);
        packets
            .into_iter()
            .flatten()
            .map(|(seq, pkt)| (*seq, pkt.clone()))
            .collect()
    }

    /// Take packet `seq` of `seid` out, for the one caller that gets `true`. A buffer
    /// that is empty then ends its episode.
    pub fn take(&self, seid: u64, seq: u64) -> bool {
        let mut inner = self.lock();
        let Some(session) = inner.sessions.get_mut(&seid) else {
            return false;
        };
        let taken = session.packets.remove(&seq).is_some();
        if session.packets.is_empty() {
            inner.sessions.remove(&seid);
        }
        taken
    }

    /// Discard the packets of `seid` and end its episode: how many there were.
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

    const FIRST: Pushed = Pushed::Buffered { first: true };
    const NEXT: Pushed = Pushed::Buffered { first: false };

    #[test]
    fn an_episode_has_one_first_packet() {
        let b = DlBuffers::default();
        assert_eq!(b.push(1, &[1, 2, 3], 8), FIRST);
        assert_eq!(b.push(1, &[4, 5, 6], 8), NEXT);
        assert_eq!(b.push(2, &[9], 8), FIRST, "another session's");
        let pkts = b.peek(1);
        assert_eq!(pkts.len(), 2);
        assert_eq!(&pkts[0].1[..], [1, 2, 3], "oldest first");
        for (seq, _) in &pkts {
            assert!(b.take(1, *seq));
            assert!(!b.take(1, *seq), "once");
        }
        assert_eq!(b.push(1, &[7], 8), FIRST, "an emptied buffer ends it");
        assert_eq!(b.clear(1), 1);
        assert_eq!((b.len(1), b.len(2)), (0, 1));
    }

    #[test]
    fn a_full_buffer_takes_no_packet() {
        let b = DlBuffers::default();
        assert_eq!(b.push(1, &[1], 2), FIRST);
        assert_eq!(b.push(1, &[2], 2), NEXT);
        assert_eq!(b.push(1, &[3], 2), Pushed::Full);
        assert_eq!(b.len(1), 2);
    }
}
