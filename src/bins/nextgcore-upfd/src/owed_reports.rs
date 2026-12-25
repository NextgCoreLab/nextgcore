//! What the CP functions must still be told about paths and tunnels (#3242).
//!
//! A user plane path that failed or recovered, and a tunnel whose peer no longer has it,
//! are states: a CP function that is not told keeps sessions on them (TS 23.527 §5.3.2.1,
//! §5.4.1). They are kept here until the PFCP side takes them, once for each path and
//! tunnel, so a burst of other reports cannot push them out of a full queue.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard};

use crate::pfcp_path::PATHS_PER_NODE_REPORT;

/// A tunnel an Error Indication was received for: the UP SEID of the session that sends
/// to it, its TEID and its GTP-U peer.
pub type Tunnel = (u64, u32, IpAddr);

/// The most paths, and the most tunnels, that wait at once. Only paths in use and
/// tunnels of present sessions are raised, so this bounds the memory, not the use.
const MAX_WAITING: usize = 65_536;

#[derive(Debug, Default)]
pub struct OwedReports {
    owed: Mutex<Owed>,
    raised: tokio::sync::Notify,
}

#[derive(Debug, Default)]
struct Owed {
    /// Paths by peer address, and whether the path failed.
    paths: BTreeMap<IpAddr, bool>,
    /// Tunnels, the longest waiting first; `waiting` holds the same ones.
    tunnels: VecDeque<Tunnel>,
    waiting: HashSet<Tunnel>,
}

impl OwedReports {
    fn lock(&self) -> MutexGuard<'_, Owed> {
        self.owed.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The paths to `peers` failed or recovered, all at once: one report can name them.
    /// The number of those there is no room for.
    pub fn raise_paths(&self, peers: &[IpAddr], failed: bool) -> u64 {
        let mut refused = 0;
        let mut owed = self.lock();
        for peer in peers {
            if owed.paths.len() >= MAX_WAITING && !owed.paths.contains_key(peer) {
                refused += 1;
            } else {
                owed.paths.insert(*peer, failed);
            }
        }
        drop(owed);
        self.raised.notify_one();
        refused
    }

    /// The peer of `tunnel` does not have it. `false` when there is no room for it.
    pub fn raise_tunnel(&self, tunnel: Tunnel) -> bool {
        let mut owed = self.lock();
        if owed.waiting.contains(&tunnel) {
            return true;
        }
        if owed.waiting.len() >= MAX_WAITING {
            return false;
        }
        owed.waiting.insert(tunnel);
        owed.tunnels.push_back(tunnel);
        drop(owed);
        self.raised.notify_one();
        true
    }

    /// Take the paths that failed, or when there are none the recovered ones, at most
    /// [`PATHS_PER_NODE_REPORT`]: the others keep waiting. `states`
    /// reads what the paths are now, `true` for a failed one: a path is reported as it
    /// is, not as it was when it was raised.
    pub fn take_paths(
        &self,
        states: impl FnOnce() -> HashMap<IpAddr, bool>,
    ) -> Option<(bool, Vec<IpAddr>)> {
        let mut owed = self.lock();
        if owed.paths.is_empty() {
            return None;
        }
        // Read under the lock: a change after it raises the path anew.
        let states = states();
        for (peer, failed) in &mut owed.paths {
            *failed = states.get(peer).copied().unwrap_or(*failed);
        }
        let failure = owed.paths.values().any(|failed| *failed);
        let mut peers = Vec::new();
        owed.paths.retain(|peer, failed| {
            let taken = *failed == failure && peers.len() < PATHS_PER_NODE_REPORT;
            if taken {
                peers.push(*peer);
            }
            !taken
        });
        Some((failure, peers))
    }

    /// Take the tunnel that waits longest.
    pub fn take_tunnel(&self) -> Option<Tunnel> {
        let mut owed = self.lock();
        let tunnel = owed.tunnels.pop_front()?;
        owed.waiting.remove(&tunnel);
        Some(tunnel)
    }

    /// Wait until something was raised since the last call.
    pub async fn raised(&self) {
        self.raised.notified().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(n: u32) -> IpAddr {
        IpAddr::V4(n.into())
    }

    /// #3242: several events of one path or tunnel are one report, with the state the
    /// path has when it is taken.
    #[test]
    fn a_path_and_a_tunnel_wait_once_with_their_latest_state_3242() {
        let owed = OwedReports::default();
        for (peer, failed) in [(1, true), (2, true), (1, false), (3, false), (4, true)] {
            assert_eq!(owed.raise_paths(&[ip(peer)], failed), 0);
        }
        // The path table knows 3 as failed by now, and 4 no longer.
        let states = || HashMap::from([(ip(3), true)]);
        let failed = vec![ip(2), ip(3), ip(4)];
        assert_eq!(owed.take_paths(states), Some((true, failed)));
        let known = || HashMap::new();
        assert_eq!(owed.take_paths(known), Some((false, vec![ip(1)])));
        assert_eq!(owed.take_paths(known), None);

        for teid in [7, 8, 7] {
            assert!(owed.raise_tunnel((1, teid, ip(1))));
        }
        let next = || owed.take_tunnel().map(|t| t.1);
        assert_eq!((next(), next(), next()), (Some(7), Some(8), None));
        assert!(
            owed.raise_tunnel((1, 7, ip(1))),
            "a new one after it was taken"
        );
        assert!(owed.take_tunnel().is_some());
    }

    /// #3242: more paths than one report names are several reports, the failed ones
    /// first, with none twice and none missing.
    #[test]
    fn many_paths_are_several_reports_3242() {
        let owed = OwedReports::default();
        let max = PATHS_PER_NODE_REPORT as u32;
        let failed: Vec<_> = (0..2 * max + 10).map(ip).collect();
        let recovered: Vec<_> = (1000..1000 + max + 1).map(ip).collect();
        owed.raise_paths(&recovered, false);
        owed.raise_paths(&failed, true);
        let reports: Vec<_> = std::iter::from_fn(|| owed.take_paths(HashMap::new)).collect();
        let shape: Vec<_> = reports.iter().map(|(f, p)| (*f, p.len() as u32)).collect();
        let want = [
            (true, max),
            (true, max),
            (true, 10),
            (false, max),
            (false, 1),
        ];
        assert_eq!(shape, want);
        let named = |failure| {
            let of = reports.iter().filter(|(f, _)| *f == failure);
            of.flat_map(|(_, p)| p.clone()).collect::<Vec<_>>()
        };
        assert_eq!((named(true), named(false)), (failed, recovered));
    }

    /// #3242: the memory has a bound, and what already waits is not refused.
    #[test]
    fn what_waits_is_bounded_3242() {
        let owed = OwedReports::default();
        let max = MAX_WAITING as u32;
        let all: Vec<_> = (0..=max).map(ip).collect();
        assert_eq!(owed.raise_paths(&all, true), 1);
        for n in 0..max {
            assert!(owed.raise_tunnel((1, n, ip(1))));
        }
        assert!(!owed.raise_tunnel((1, max, ip(1))));
        assert_eq!(owed.raise_paths(&[ip(0)], false), 0);
        assert!(owed.raise_tunnel((1, 0, ip(1))));
        assert!(owed.take_tunnel().is_some());
        assert!(owed.raise_tunnel((1, max, ip(1))));
    }
}
