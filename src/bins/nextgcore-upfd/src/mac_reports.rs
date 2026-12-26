//! The reports of the MAC addresses of a UE to the SMF (#3509, TS 29.244 §5.13.5).
//!
//! A URR with the reporting trigger MACAR on an uplink PDR of an Ethernet PDU session asks for
//! them. Nothing is queued: the check that runs each second compares what the switch knows with
//! what the SMF was told, and the difference is the report. So a report has all that changed in
//! that second, and what is not delivered is found again.
//!
//! The MAC addresses are data of the subscriber: they are in no log line.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::time::{Duration, Instant};

use crate::ethernet::{Key, Mac, Vlan};
use crate::n4_build::pfcp_ie;

/// The most addresses in a report, so that it fits into a datagram also when each has a VLAN of
/// its own. The next report has the others.
const MAX_IN_REPORT: usize = 64;
/// How long after a report that was refused, or not answered, the next one is sent.
const RETRY: Duration = Duration::from_secs(10);
/// The shortest Ethernet Inactivity Timer, in seconds. With the 1 s between two checks, an address
/// could be used and count as unused before it was reported.
const MIN_TIMER: u32 = 2;

/// What a URR reports of the MAC addresses of its session.
#[derive(Debug, Default)]
pub(crate) struct MacReports {
    /// The trigger MACAR.
    on: bool,
    /// The Ethernet Inactivity Timer.
    timer: Option<Duration>,
    /// The addresses that the SMF knows, and when each was last used.
    told: HashMap<Key, Instant>,
    not_before: Option<Instant>,
}

/// What is new since the last report.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct MacChanges {
    detected: Vec<Key>,
    /// Not used for the Ethernet Inactivity Timer; with the last use.
    removed: Vec<(Key, Instant)>,
    /// No longer remembered, and not reported.
    dropped: Vec<Key>,
}

/// Without the addresses.
impl fmt::Debug for MacChanges {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (detected, removed) = (self.detected.len(), self.removed.len());
        write!(f, "MacChanges({detected} detected, {removed} removed)")
    }
}

impl MacReports {
    /// Apply a Create or an Update URR: what it does not carry stays as it is. A request to
    /// start starts with the addresses that are known.
    pub(crate) fn provision(&mut self, on: Option<bool>, timer: Option<u32>) {
        if let Some(on) = on.filter(|on| *on != self.on) {
            self.on = on;
            self.told.clear();
            self.not_before = None;
        }
        if let Some(secs) = timer {
            self.timer = (secs > 0).then(|| Duration::from_secs(secs.max(MIN_TIMER).into()));
        }
    }

    pub(crate) fn is_on(&self) -> bool {
        self.on
    }

    /// What to report now. `known`: the addresses behind the session and when each was last used.
    /// `most`: how many the SMF is thought to know at most. Beyond it those that were not used for
    /// the longest time count as removed, so that a UE that changes its address again and again
    /// does not fill the memory.
    pub(crate) fn changes(
        &mut self,
        known: &[(Key, Instant)],
        most: usize,
        now: Instant,
    ) -> MacChanges {
        // Also while waiting: the switch may forget an address before it counts as removed.
        for (key, used) in known {
            if let Some(last) = self.told.get_mut(key) {
                *last = *used;
            }
        }
        if !self.on || self.not_before.is_some_and(|t| now < t) {
            return MacChanges::default();
        }
        let is_idle = |used: &Instant| {
            let unused = now.saturating_duration_since(*used);
            self.timer.is_some_and(|timer| unused > timer)
        };
        let mut detected: Vec<Key> = known
            .iter()
            .filter(|(key, used)| !self.told.contains_key(key) && !is_idle(used))
            .map(|(key, _)| *key)
            .collect();
        let told = self.told.iter().map(|(key, used)| (*key, *used));
        let (mut removed, mut kept): (Vec<_>, Vec<_>) = told.partition(|(_, used)| is_idle(used));
        let mut dropped = Vec::new();
        let over = (kept.len() + detected.len()).saturating_sub(most);
        if over > 0 {
            let known: HashSet<&Key> = known.iter().map(|(key, _)| key).collect();
            kept.retain(|(key, _)| !known.contains(key));
            kept.sort_by_key(|(_, used)| *used);
            kept.truncate(over);
            match self.timer {
                Some(_) => removed.extend(kept),
                None => dropped.extend(kept.iter().map(|(key, _)| *key)),
            }
        }
        removed.truncate(MAX_IN_REPORT);
        detected.truncate(MAX_IN_REPORT - removed.len());
        MacChanges {
            detected,
            removed,
            dropped,
        }
    }

    /// The SMF is told of `changes`.
    pub(crate) fn told(&mut self, changes: &MacChanges, now: Instant) {
        let removed = changes.removed.iter().map(|(key, _)| key);
        for key in removed.chain(&changes.dropped) {
            self.told.remove(key);
        }
        self.told.extend(changes.detected.iter().map(|k| (*k, now)));
    }

    /// The report with `changes` was refused, or not answered.
    pub(crate) fn not_told(&mut self, changes: &MacChanges, now: Instant) {
        if changes.is_empty() || !self.on {
            return;
        }
        for key in &changes.detected {
            self.told.remove(key);
        }
        for (key, used) in &changes.removed {
            // Unless it was detected again since.
            self.told.entry(*key).or_insert(*used);
        }
        self.not_before = Some(now + RETRY);
    }
}

impl MacChanges {
    pub fn is_empty(&self) -> bool {
        self.detected.is_empty() && self.removed.is_empty()
    }

    /// The IEs in the Ethernet Traffic Information (TS 29.244 Table 7.5.8.3-3): a list for each
    /// VLAN.
    pub(crate) fn ies(&self) -> Vec<(u16, Vec<u8>)> {
        let removed: Vec<Key> = self.removed.iter().map(|(key, _)| *key).collect();
        let detected = lists(&self.detected).map(|v| (pfcp_ie::MAC_ADDRESSES_DETECTED, v));
        let removed = lists(&removed).map(|v| (pfcp_ie::MAC_ADDRESSES_REMOVED, v));
        detected.chain(removed).collect()
    }
}

/// The values of the IEs for `keys` (§8.2.103, §8.2.104).
fn lists(keys: &[Key]) -> impl Iterator<Item = Vec<u8>> {
    let mut vlans: BTreeMap<Vlan, Vec<Mac>> = BTreeMap::new();
    for (vlan, mac) in keys {
        vlans.entry(*vlan).or_default().push(*mac);
    }
    vlans.into_iter().map(|((s_vid, c_vid), mut macs)| {
        macs.sort();
        // At most MAX_IN_REPORT.
        let mut value = vec![macs.len() as u8];
        value.extend(macs.concat());
        for vid in [c_vid, s_vid] {
            // §8.2.94: the VID alone, as the PCP and the DEI are those of a frame.
            let [high, low] = vid.to_be_bytes();
            match vid {
                0 => value.push(0),
                _ => value.extend([3, 4, high << 4, low]),
            }
        }
        value
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TIMER: Duration = Duration::from_secs(60);

    fn key(n: u16) -> Key {
        let [high, low] = n.to_be_bytes();
        ((0, 0), [2, 0, 0, 0, high, low])
    }

    fn keys(n: std::ops::Range<u16>, used: Instant) -> Vec<(Key, Instant)> {
        n.map(|n| (key(n), used)).collect()
    }

    fn started(timer: Option<u32>) -> (MacReports, Instant) {
        let mut reports = MacReports::default();
        reports.provision(Some(true), timer);
        (reports, Instant::now())
    }

    /// Report what there is, and give it as the numbers of the addresses.
    fn next(
        r: &mut MacReports,
        known: &[(Key, Instant)],
        most: usize,
        now: Instant,
    ) -> [Vec<u16>; 3] {
        let changes = r.changes(known, most, now);
        r.told(&changes, now);
        numbers(&changes)
    }

    fn numbers(changes: &MacChanges) -> [Vec<u16>; 3] {
        let of = |keys: Vec<Key>| {
            let n = |k: &Key| u16::from_be_bytes([k.1[4], k.1[5]]);
            let mut all: Vec<u16> = keys.iter().map(n).collect();
            all.sort();
            all
        };
        let removed = changes.removed.iter().map(|(key, _)| *key).collect();
        [
            of(changes.detected.clone()),
            of(removed),
            of(changes.dropped.clone()),
        ]
    }

    #[test]
    fn an_address_is_reported_once_and_removed_by_the_timer_3509() {
        let (mut r, t) = started(Some(60));
        assert_eq!(
            next(&mut r, &keys(1..3, t), 99, t),
            [vec![1, 2], vec![], vec![]]
        );
        assert!(r.changes(&keys(1..3, t), 99, t).is_empty());
        // 1 is used, 2 is not; the switch still has both.
        let later = t + TIMER;
        let known = [(key(1), later), (key(2), t)];
        assert!(
            r.changes(&known, 99, later).is_empty(),
            "not longer than the timer"
        );
        let later = later + Duration::from_secs(1);
        assert_eq!(next(&mut r, &known, 99, later), [vec![], vec![2], vec![]]);
        assert!(r.changes(&known, 99, later).is_empty());
        // The switch has forgotten 1, or it is behind another session: it counts from its use.
        assert!(r.changes(&[], 99, t + 2 * TIMER).is_empty());
        let later = t + 2 * TIMER + Duration::from_secs(1);
        assert_eq!(next(&mut r, &[], 99, later), [vec![], vec![1], vec![]]);
        assert_eq!(next(&mut r, &keys(1..2, later), 99, later)[0], [1]);
    }

    /// Used right after a check, and looked at a little late.
    #[test]
    fn a_timer_as_short_as_the_check_still_reports_3509() {
        let (mut r, t) = started(Some(1));
        let late = t + Duration::from_millis(1100);
        assert_eq!(next(&mut r, &keys(1..2, t), 99, late)[0], [1]);
    }

    #[test]
    fn without_the_timer_none_is_removed_3509() {
        for zero in [None, Some(0)] {
            let (mut r, t) = started(zero);
            next(&mut r, &keys(1..2, t), 99, t);
            let later = t + 1000 * TIMER;
            assert!(r.changes(&[], 99, later).is_empty());
            // It was not reported as removed, so it is not new.
            assert!(r.changes(&keys(1..2, later), 99, later).is_empty());
        }
    }

    /// A UE that changes its address again and again.
    #[test]
    fn the_addresses_that_are_remembered_are_limited_3509() {
        for timer in [None, Some(3600)] {
            let (mut r, t) = started(timer);
            let at = |s: u64| t + Duration::from_secs(s);
            next(&mut r, &keys(1..2, at(0)), 3, at(0));
            next(&mut r, &keys(2..3, at(1)), 3, at(1));
            next(&mut r, &keys(3..4, at(2)), 3, at(2));
            // 1 is the oldest but still behind the session, so 2 goes.
            let known = [(key(1), at(0)), (key(4), at(3))];
            let [detected, removed, dropped] = next(&mut r, &known, 3, at(3));
            assert_eq!(detected, [4]);
            let gone = if timer.is_some() { removed } else { dropped };
            assert_eq!(gone, [2], "{timer:?}");
            assert_eq!(r.told.len(), 3);
        }
    }

    #[test]
    fn a_report_has_as_many_as_fit_3509() {
        let (mut r, t) = started(Some(60));
        let known = keys(0..100, t);
        assert_eq!(next(&mut r, &known, 200, t)[0].len(), 64);
        assert_eq!(next(&mut r, &known, 200, t)[0].len(), 36);
        let later = t + 2 * TIMER;
        let known = keys(100..110, later);
        let sizes = |[d, r, _]: [Vec<u16>; 3]| (d.len(), r.len());
        assert_eq!(sizes(next(&mut r, &known, 200, later)), (0, 64));
        assert_eq!(sizes(next(&mut r, &known, 200, later)), (10, 36));
        // Each in a VLAN of its own, they fit into a datagram.
        let own = |n: u16| (((n + 1, n + 1), [2; 6]), t);
        let (mut r, _) = started(None);
        let known: Vec<_> = (0..64).map(own).collect();
        let ies = r.changes(&known, 200, t).ies();
        let octets: usize = ies.iter().map(|(_, v)| v.len() + 4).sum();
        assert_eq!((ies.len(), octets), (64, 64 * 19));
    }

    #[test]
    fn a_report_that_is_lost_comes_again_later_3509() {
        let (mut r, t) = started(Some(60));
        next(&mut r, &keys(1..2, t), 99, t);
        let later = t + 2 * TIMER;
        let known = keys(2..3, later);
        let lost = r.changes(&known, 99, later);
        assert_eq!(numbers(&lost), [vec![2], vec![1], vec![]]);
        r.told(&lost, later);
        r.not_told(&lost, later);
        assert!(r
            .changes(&known, 99, later + Duration::from_secs(9))
            .is_empty());
        let again = later + RETRY;
        assert_eq!(numbers(&r.changes(&known, 99, again)), numbers(&lost));
        // The use of an address counts while it waits.
        let used = keys(2..3, again + TIMER);
        next(&mut r, &known, 99, again);
        r.not_told(
            &MacChanges {
                detected: vec![key(9)],
                ..Default::default()
            },
            again + TIMER,
        );
        assert!(r.changes(&used, 99, again + TIMER).is_empty());
        let end = again + TIMER + RETRY;
        assert!(r.changes(&[], 99, end).is_empty());
        // One without addresses does not hold up the next.
        r.not_told(&MacChanges::default(), end);
        assert_eq!(numbers(&r.changes(&keys(3..4, end), 99, end))[0], [3]);
        // Detected again since: it is still there.
        let (mut r, t) = started(Some(60));
        next(&mut r, &keys(1..2, t), 99, t);
        let removal = r.changes(&[], 99, later);
        r.told(&removal, later);
        next(&mut r, &keys(1..2, later), 99, later);
        r.not_told(&removal, later);
        assert!(r.changes(&[], 99, later + RETRY).is_empty());
    }

    #[test]
    fn an_update_changes_what_it_has_3509() {
        let (mut r, t) = started(Some(60));
        let known = keys(1..2, t);
        next(&mut r, &known, 99, t);
        r.provision(None, Some(120));
        r.provision(Some(true), None);
        assert!(
            r.changes(&known, 99, t + 2 * TIMER).is_empty(),
            "neither again nor removed"
        );
        r.provision(Some(false), None);
        assert!(r.changes(&keys(1..5, t), 99, t).is_empty());
        r.provision(Some(true), None);
        assert_eq!(next(&mut r, &known, 99, t)[0], [1]);
    }

    #[test]
    fn no_address_is_in_a_log_line_3509() {
        let (mut r, t) = started(None);
        let changes = r.changes(&keys(1..3, t), 99, t);
        assert_eq!(format!("{changes:?}"), "MacChanges(2 detected, 0 removed)");
    }
}
