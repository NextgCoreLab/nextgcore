//! SenE selection: which Sensing Entities senfd keeps active for a tracked
//! object (TS 23.137 §5.2.2 l.276-277; nextgsim#469 plan §5 item 6, §7.7).
//!
//! - **Search.** Until a track is confirmed, and again once every confirmed
//!   track is gone, every SenE is active: senfd cannot know where to look.
//! - **Select** a SenE when an object's position predicted [`PREDICT_MS`]
//!   ahead is within its sensing range less [`SELECT_MARGIN_M`] (3-D).
//! - **Deselect** it when no object is within its range now.
//! - **Dwell.** A SenE that changed stays as it is for [`DWELL_MS`], so a
//!   track at a range edge does not flap (plan §7.7: exactly one
//!   `predicted-entry` and one `exit`).
//! - The last active SenE is never deselected while a track is confirmed;
//!   with none active nothing could keep the track, and losing it would
//!   restart the search.
//!
//! Each change is a [`Transition`] with its reason, logged as
//! `SENF selection active=<old>-><new> obj=<o> reason=<r>`, where a state is
//! a set or `searching` (every SenE active, none decided). A set is written
//! west to east (by e, then n, then id), so the story reads
//! `active=searching->{west}` (track-confirmed), `{west}->{west,east}`
//! (predicted-entry), `{west,east}->{east}` (exit) whatever order the SenEs
//! set up in. A lost track reads `active=<set>->searching reason=track-lost`;
//! the last active SenE expiring, `active=<set>->searching obj=-
//! reason=sene-lost`. One line never has the same state on both sides.
//!
//! The SenEs are those SEN2 holds a live session for ([`Selection::set_senes`]).
//! A SenE that sets up while senfd is searching is active at once; one that
//! sets up while a track is confirmed waits for the select test; an active
//! SenE whose session expires leaves the set (`reason=sene-lost`), and if it
//! was the last one the search restarts. A SenE that sets up again under its
//! `seneId` (a restarted gNB) keeps its place.
//!
//! Mode `static-selection` (a demo control) keeps every SenE active and never
//! changes.
//!
//! **Requested areas** (TS 23.137 §5.2.2 selects by the target area; #3100).
//! The rules above follow the tracked objects only, which is what the tracking
//! demos show. Without them senfd runs [`Mode::Coverage`]: every SenE that
//! covers part of an area of a subscription whose sensing window is open stays
//! active, tracked object or not, so a second object in another requested area
//! is found. Tracked objects add SenEs by the same select, exit and dwell
//! rules, and a SenE that covers no requested area and holds no object is
//! idle. While no area is known (no window open, or no `senf.tracking.origin`)
//! every SenE is active. There is no search state and no last-SenE rule.
//!
//! SEN2 owns the [`Selection`] under its state lock ([`crate::sen2`]) and
//! publishes its state ([`Selection::state`]: a set, or `searching`) to an
//! [`ActiveSet`], which readers that may not take that lock use (validation's
//! phase, nextgsim#469 C5b2c).

use crate::lock_order;
use crate::tracker::linalg::V3;
use crate::tracker::SenE;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

/// How far ahead the select test looks, ms.
pub const PREDICT_MS: u64 = 2_000;
/// The select test's margin inside the sensing range, metres.
pub const SELECT_MARGIN_M: f64 = 5.0;
/// How long a SenE that changed keeps its state, ms.
pub const DWELL_MS: u64 = 2_000;
/// The searching state in a transition line and the published set: every
/// SenE is active, none decided.
pub const SEARCHING: &str = "searching";

/// A confirmed object as selection sees it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Target {
    pub object_id: u64,
    pub position_enu_m: V3,
    pub velocity_enu_mps: V3,
}

/// Why the active set changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// The first confirmed track ended the search.
    TrackConfirmed,
    /// A SenE was selected ahead of the object.
    PredictedEntry,
    /// The object left a SenE's range.
    Exit,
    /// Every confirmed track ended: the search restarts.
    TrackLost,
    /// An active SenE's session expired (and, if it was the last, the search
    /// restarts).
    SeneLost,
    /// The requested areas, or the SenEs covering them, changed.
    AreaCoverage,
}

impl Reason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TrackConfirmed => "track-confirmed",
            Self::PredictedEntry => "predicted-entry",
            Self::Exit => "exit",
            Self::TrackLost => "track-lost",
            Self::SeneLost => "sene-lost",
            Self::AreaCoverage => "area-coverage",
        }
    }

    /// Every reason, for the metric labels.
    pub const ALL: [Reason; 6] = [
        Self::TrackConfirmed,
        Self::PredictedEntry,
        Self::Exit,
        Self::TrackLost,
        Self::SeneLost,
        Self::AreaCoverage,
    ];
}

/// One change of the active set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transition {
    /// The states before and after: a set rendered west to east
    /// (`{west,east}`), or [`SEARCHING`].
    pub old: String,
    pub new: String,
    /// The object the change is for; none when the search restarts.
    pub object_id: Option<u64>,
    pub reason: Reason,
}

impl Transition {
    /// The log line's body after `SENF selection `.
    pub fn line(&self) -> String {
        let obj = self
            .object_id
            .map_or_else(|| "-".to_string(), |o| o.to_string());
        format!(
            "active={}->{} obj={obj} reason={}",
            self.old,
            self.new,
            self.reason.as_str()
        )
    }
}

/// How senfd selects (the demo's senfd modes; `honest` is [`Mode::Dynamic`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// The requested areas and the tracked objects (senfd's own).
    Coverage,
    /// The tracked objects only (the tracking demos).
    Dynamic,
    /// Every SenE, always.
    Static,
}

/// Selection's state as last decided ([`Selection::state`]: a set rendered
/// west to east, or [`SEARCHING`]; static mode always a set), for readers that
/// may not take SEN2's state lock. Lock order: a leaf
/// ([`lock_order::Rank::Selection`]): nothing is taken while it is held.
#[derive(Debug, Default)]
pub struct ActiveSet {
    text: Mutex<String>,
}

impl ActiveSet {
    #[cfg_attr(not(any(test, feature = "demo-d442a-senf-tracking")), allow(dead_code))] // validation's phase
    pub fn get(&self) -> String {
        lock_order::lock(&self.text, lock_order::Rank::Selection).clone()
    }

    pub fn set(&self, set: String) {
        *lock_order::lock(&self.text, lock_order::Rank::Selection) = set;
    }
}

fn sort_west_to_east(senes: &mut [SenE]) {
    senes.sort_by(|a, b| {
        a.position_enu_m[0]
            .total_cmp(&b.position_enu_m[0])
            .then(a.position_enu_m[1].total_cmp(&b.position_enu_m[1]))
            .then(a.id.cmp(&b.id))
    });
}

/// The selection state over the SenEs set up.
#[derive(Debug, Clone)]
pub struct Selection {
    mode: Mode,
    senes: Vec<SenE>,
    searching: bool,
    active: BTreeSet<String>,
    /// When each SenE last changed, ms.
    changed_ms: BTreeMap<String, u64>,
    /// For each active SenE, the object last within its range (the nearest
    /// one): the object an exit is reported for.
    holders: BTreeMap<String, u64>,
}

fn range(a: V3, b: V3) -> f64 {
    let d = [a[0] - b[0], a[1] - b[1], a[2] - b[2]];
    (d[0] * d[0] + d[1] * d[1] + d[2] * d[2]).sqrt()
}

impl Default for Selection {
    /// Dynamic, with no SenE yet.
    fn default() -> Self {
        Self::new(Mode::Dynamic, Vec::new())
    }
}

impl Selection {
    /// Searching, every SenE active.
    pub fn new(mode: Mode, mut senes: Vec<SenE>) -> Self {
        sort_west_to_east(&mut senes);
        let active = senes.iter().map(|s| s.id.clone()).collect();
        Self {
            mode,
            senes,
            searching: mode != Mode::Coverage,
            active,
            changed_ms: BTreeMap::new(),
            holders: BTreeMap::new(),
        }
    }

    pub fn is_active(&self, sene_id: &str) -> bool {
        self.active.contains(sene_id)
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// Whether SEN2 should keep `sene_id` ACTIVE: every SenE while searching
    /// or in static mode, including one not yet in the list (it is setting up
    /// now); otherwise the active set. By coverage a SenE not yet in the list
    /// is active until the next update decides.
    pub fn selects(&self, sene_id: &str) -> bool {
        self.mode == Mode::Static
            || self.searching
            || self.active.contains(sene_id)
            || (self.mode == Mode::Coverage && !self.senes.iter().any(|s| s.id == sene_id))
    }

    /// Replace the SenE list with the live sessions'. Returns the change when
    /// an active SenE is gone.
    pub fn set_senes(&mut self, mut senes: Vec<SenE>) -> Vec<Transition> {
        sort_west_to_east(&mut senes);
        let old = self.state();
        let ids: BTreeSet<String> = senes.iter().map(|s| s.id.clone()).collect();
        self.senes = senes;
        if self.mode == Mode::Static || self.searching {
            self.active = ids;
            return Vec::new();
        }
        let lost: Vec<String> = self.active.difference(&ids).cloned().collect();
        if lost.is_empty() {
            return Vec::new();
        }
        for id in &lost {
            self.active.remove(id);
            self.changed_ms.remove(id);
            self.holders.remove(id);
        }
        if self.active.is_empty() && self.mode == Mode::Dynamic {
            self.searching = true;
            self.active = ids;
            self.changed_ms.clear();
            self.holders.clear();
        }
        vec![Transition {
            old,
            new: self.state(),
            object_id: None,
            reason: Reason::SeneLost,
        }]
    }

    pub fn is_searching(&self) -> bool {
        self.searching
    }

    /// A set, west to east.
    fn render(&self, set: &BTreeSet<String>) -> String {
        let ids: Vec<&str> = self
            .senes
            .iter()
            .filter(|s| set.contains(&s.id))
            .map(|s| s.id.as_str())
            .collect();
        format!("{{{}}}", ids.join(","))
    }

    /// The current active set, west to east.
    pub fn active_set(&self) -> String {
        self.render(&self.active)
    }

    /// The state as transition lines and the published set write it:
    /// [`SEARCHING`] while dynamic selection searches (every SenE active
    /// because none is decided), otherwise the active set.
    pub fn state(&self) -> String {
        if self.mode == Mode::Dynamic && self.searching {
            SEARCHING.to_string()
        } else {
            self.active_set()
        }
    }

    fn dwelling(&self, id: &str, now_ms: u64) -> bool {
        self.changed_ms
            .get(id)
            .is_some_and(|t| now_ms < t.saturating_add(DWELL_MS))
    }

    /// Record, for each active SenE, the nearest object within its range.
    fn note_holders(&mut self, targets: &[Target]) {
        for s in &self.senes {
            if !self.active.contains(&s.id) {
                continue;
            }
            let at = s.position_enu_m;
            let holder = targets
                .iter()
                .map(|t| (range(t.position_enu_m, at), t.object_id))
                .filter(|(d, _)| *d <= s.sensing_range_m)
                .min_by(|a, b| a.0.total_cmp(&b.0));
            if let Some((_, obj)) = holder {
                self.holders.insert(s.id.clone(), obj);
            }
        }
    }

    /// The SenEs whose predicted test selects one of `targets`, with the first
    /// target that does.
    fn wanted(&self, targets: &[Target]) -> BTreeMap<String, u64> {
        let ahead = PREDICT_MS as f64 / 1000.0;
        let mut out = BTreeMap::new();
        for s in &self.senes {
            let hit = targets.iter().find(|t| {
                let p = t.position_enu_m;
                let v = t.velocity_enu_mps;
                let predicted = [
                    p[0] + ahead * v[0],
                    p[1] + ahead * v[1],
                    p[2] + ahead * v[2],
                ];
                range(predicted, s.position_enu_m) <= s.sensing_range_m - SELECT_MARGIN_M
            });
            if let Some(t) = hit {
                out.insert(s.id.clone(), t.object_id);
            }
        }
        out
    }

    /// [`Mode::Coverage`]'s update: `covering` holds the SenEs that cover a
    /// requested area, `None` when no area is known (every SenE is active).
    fn update_coverage(
        &mut self,
        now_ms: u64,
        targets: &[Target],
        covering: Option<&BTreeSet<String>>,
    ) -> Vec<Transition> {
        let requested = |id: &str| covering.is_none_or(|c| c.contains(id));
        let near = |s: &SenE| {
            targets
                .iter()
                .any(|t| range(t.position_enu_m, s.position_enu_m) <= s.sensing_range_m)
        };
        let mut out = Vec::new();
        let old = self.state();
        let mut exits = Vec::new();
        let mut changed = false;
        for s in &self.senes {
            let active = self.active.contains(&s.id);
            if requested(&s.id) {
                changed |= self.active.insert(s.id.clone());
            } else if active && !self.dwelling(&s.id, now_ms) && !near(s) {
                if self.holders.contains_key(&s.id) {
                    exits.push(s.id.clone());
                } else {
                    changed |= self.active.remove(&s.id);
                }
            }
        }
        if changed {
            out.push(Transition {
                old,
                new: self.state(),
                object_id: None,
                reason: Reason::AreaCoverage,
            });
        }
        for id in exits {
            let old = self.state();
            self.active.remove(&id);
            let object_id = self.holders.remove(&id);
            self.changed_ms.insert(id, now_ms);
            out.push(Transition {
                old,
                new: self.state(),
                object_id,
                reason: Reason::Exit,
            });
        }
        out.extend(self.enter(now_ms, self.wanted(targets)));
        self.note_holders(targets);
        out
    }

    /// [`Self::update`], with the SenEs that cover a requested area:
    /// [`Mode::Coverage`] keeps them active, the other modes ignore them.
    pub fn update_covering(
        &mut self,
        now_ms: u64,
        targets: &[Target],
        covering: Option<&BTreeSet<String>>,
    ) -> Vec<Transition> {
        if self.mode == Mode::Coverage {
            self.update_coverage(now_ms, targets, covering)
        } else {
            self.update(now_ms, targets)
        }
    }

    /// Activate each inactive SenE of `wanted` that is not dwelling.
    fn enter(&mut self, now_ms: u64, wanted: BTreeMap<String, u64>) -> Vec<Transition> {
        let mut out = Vec::new();
        for (id, obj) in wanted {
            if self.active.contains(&id) || self.dwelling(&id, now_ms) {
                continue;
            }
            let old = self.state();
            self.active.insert(id.clone());
            self.changed_ms.insert(id, now_ms);
            out.push(Transition {
                old,
                new: self.state(),
                object_id: Some(obj),
                reason: Reason::PredictedEntry,
            });
        }
        out
    }

    /// Update with the confirmed objects at `now_ms` and return the changes,
    /// exits before entries. No area is known here; see [`Self::update_covering`].
    pub fn update(&mut self, now_ms: u64, targets: &[Target]) -> Vec<Transition> {
        match self.mode {
            Mode::Static => return Vec::new(),
            Mode::Coverage => return self.update_coverage(now_ms, targets, None),
            Mode::Dynamic => {}
        }
        let mut out = Vec::new();
        if targets.is_empty() {
            if !self.searching {
                let old = self.state();
                self.searching = true;
                self.active = self.senes.iter().map(|s| s.id.clone()).collect();
                self.changed_ms.clear();
                self.holders.clear();
                out.push(Transition {
                    old,
                    new: self.state(),
                    object_id: None,
                    reason: Reason::TrackLost,
                });
            }
            return out;
        }
        if self.senes.is_empty() {
            // No SenE to select from (every session gone): keep searching.
            return out;
        }
        let wanted = self.wanted(targets);
        if self.searching {
            // The search ends on the SenEs the predicted test selects; with
            // none, on the SenE nearest the first target.
            let mut set: BTreeSet<String> = wanted.keys().cloned().collect();
            if set.is_empty() {
                let p = targets[0].position_enu_m;
                if let Some(s) = self.senes.iter().min_by(|a, b| {
                    range(p, a.position_enu_m).total_cmp(&range(p, b.position_enu_m))
                }) {
                    set.insert(s.id.clone());
                }
            }
            let old = self.state();
            self.searching = false;
            self.active = set;
            for s in &self.senes {
                self.changed_ms.insert(s.id.clone(), now_ms);
            }
            self.note_holders(targets);
            out.push(Transition {
                old,
                new: self.state(),
                object_id: Some(targets[0].object_id),
                reason: Reason::TrackConfirmed,
            });
            return out;
        }
        // Exits: an active SenE with no object within its range now, reported
        // for the object that last was (the one that left).
        let exits: Vec<String> = self
            .senes
            .iter()
            .filter(|s| self.active.contains(&s.id) && !self.dwelling(&s.id, now_ms))
            .filter(|s| {
                !targets
                    .iter()
                    .any(|t| range(t.position_enu_m, s.position_enu_m) <= s.sensing_range_m)
            })
            .map(|s| s.id.clone())
            .collect();
        for id in exits {
            if self.active.len() <= 1 {
                break;
            }
            let old = self.state();
            self.active.remove(&id);
            let obj = self.holders.remove(&id);
            self.changed_ms.insert(id, now_ms);
            out.push(Transition {
                old,
                new: self.state(),
                object_id: obj,
                reason: Reason::Exit,
            });
        }
        // Entries: an inactive SenE the predicted test selects.
        out.extend(self.enter(now_ms, wanted));
        self.note_holders(targets);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The d442a SenEs (in whole metres, as the gNB's `sim_position` gives
    /// them): west (0, 22, 10) and east (120, −22, 10),
    /// R 90 m. The drone starts 33.3 m from west and 109.1 m from east.
    fn senes() -> Vec<SenE> {
        let s = |id: &str, e: f64, n: f64| SenE {
            id: id.into(),
            position_enu_m: [e, n, 10.0],
            sensing_range_m: 90.0,
        };
        // Set up east first: the sets still read west to east.
        vec![s("east", 120.0, -22.0), s("west", 0.0, 22.0)]
    }

    /// The drone at `t` s from UE start: hover at (15, 0, 30) for 20 s, then
    /// 1 m/s along e to (105, 0, 30).
    fn drone(t_ms: u64, jitter_m: f64) -> Target {
        let t = t_ms as f64 / 1000.0;
        let e = (15.0 + (t - 20.0).max(0.0)).min(105.0);
        let moving = (20.0..110.0).contains(&t);
        Target {
            object_id: 42,
            position_enu_m: [e + jitter_m, 0.0, 30.0],
            velocity_enu_mps: [if moving { 1.0 } else { 0.0 }, 0.0, 0.0],
        }
    }

    /// Fly the story every `step_ms` to 130 s, the track confirmed from
    /// `confirm_ms`, with `jitter(step)` along e; the changes with their ms.
    fn fly_every(
        step_ms: u64,
        mode: Mode,
        confirm_ms: u64,
        jitter: impl Fn(u64) -> f64,
    ) -> Vec<(u64, Transition)> {
        let mut sel = Selection::new(mode, senes());
        let mut out = Vec::new();
        for k in 0..=130_000 / step_ms {
            let t_ms = k * step_ms;
            let targets = if t_ms >= confirm_ms {
                vec![drone(t_ms, jitter(k))]
            } else {
                vec![]
            };
            for tr in sel.update(t_ms, &targets) {
                // A line never reads as a no-op (S3 and C8 pin these).
                assert_ne!(tr.old, tr.new, "{}", tr.line());
                out.push((t_ms, tr));
            }
        }
        out
    }

    /// The story at 1 Hz, the times in whole seconds.
    fn fly(mode: Mode, confirm_s: u64, jitter: impl Fn(u64) -> f64) -> Vec<(u64, Transition)> {
        fly_every(1000, mode, confirm_s * 1000, jitter)
            .into_iter()
            .map(|(t, tr)| (t / 1000, tr))
            .collect()
    }

    fn lines(ts: &[(u64, Transition)]) -> Vec<String> {
        ts.iter().map(|(_, t)| t.line()).collect()
    }

    #[test]
    fn the_story_flight_reads_west_then_both_then_east_469() {
        let ts = fly(Mode::Dynamic, 4, |_| 0.0);
        assert_eq!(
            lines(&ts),
            [
                "active=searching->{west} obj=42 reason=track-confirmed",
                "active={west}->{west,east} obj=42 reason=predicted-entry",
                "active={west,east}->{east} obj=42 reason=exit",
            ]
        );
        // At 1 Hz, the next whole second after each boundary.
        let at: Vec<u64> = ts.iter().map(|(t, _)| *t).collect();
        assert_eq!(at, [4, 44, 90]);
    }

    /// The exact transition times, for S3's and the check's windows: east is
    /// selected when the 2 s-predicted e reaches 118 − √(85² − 22² − 20²) =
    /// 38.370 m (t = 43.370 s), and west is left when e passes
    /// √(90² − 22² − 20²) = 84.947 m (t = 89.947 s). Sampled every 10 ms:
    /// 43.37 s and 89.95 s. (`cargo test ... -- --nocapture` prints them.)
    #[test]
    fn the_story_transition_times_to_10_ms_469() {
        let ts = fly_every(10, Mode::Dynamic, 4_000, |_| 0.0);
        for (t, tr) in &ts {
            println!("t={:.2} s SENF selection {}", *t as f64 / 1000.0, tr.line());
        }
        let at: Vec<(u64, Reason)> = ts.iter().map(|(t, tr)| (*t, tr.reason)).collect();
        assert_eq!(
            at,
            [
                (4_000, Reason::TrackConfirmed),
                (43_370, Reason::PredictedEntry),
                (89_950, Reason::Exit),
            ]
        );
    }

    #[test]
    fn a_3_m_jittered_track_still_gives_one_entry_and_one_exit_469() {
        // ±3 m along e, alternating each second: plan §7.7's edge jitter.
        for phase in [0, 1] {
            let ts = fly(Mode::Dynamic, 4, |t| {
                if (t + phase) % 2 == 0 {
                    3.0
                } else {
                    -3.0
                }
            });
            let reasons: Vec<Reason> = ts.iter().map(|(_, t)| t.reason).collect();
            assert_eq!(
                reasons,
                [Reason::TrackConfirmed, Reason::PredictedEntry, Reason::Exit],
                "phase {phase}: {:?}",
                lines(&ts)
            );
        }
    }

    #[test]
    fn a_wobble_across_the_exit_edge_gives_one_exit_469() {
        // A 6 m wobble straddling west's 90 m edge: deselect is at R and
        // reselect at R - 5 m on the prediction, so only one exit follows.
        let ts = fly(Mode::Dynamic, 4, |t| {
            if (85..95).contains(&t) && t % 2 == 0 {
                -6.0
            } else {
                0.0
            }
        });
        let exits = ts.iter().filter(|(_, t)| t.reason == Reason::Exit).count();
        assert_eq!(exits, 1, "{:?}", lines(&ts));
    }

    #[test]
    fn search_until_confirmed_and_again_when_the_track_is_lost_469() {
        let mut sel = Selection::new(Mode::Dynamic, senes());
        assert!(sel.is_searching());
        assert!(sel.is_active("west") && sel.is_active("east"));
        assert_eq!(
            sel.update(0, &[]),
            [],
            "no track yet: still searching, no line"
        );
        sel.update(1000, &[drone(1000, 0.0)]);
        assert!(!sel.is_searching());
        assert!(!sel.is_active("east"));
        let lost = sel.update(2000, &[]);
        assert_eq!(lost.len(), 1);
        assert_eq!(
            lost[0].line(),
            "active={west}->searching obj=- reason=track-lost"
        );
        assert!(sel.is_searching() && sel.is_active("east"));
    }

    #[test]
    fn the_last_active_sene_is_kept_469() {
        let mut sel = Selection::new(Mode::Dynamic, senes());
        sel.update(0, &[drone(0, 0.0)]);
        // The object jumps out of every range: west stays, as the only one.
        let far = Target {
            position_enu_m: [0.0, 500.0, 30.0],
            ..drone(0, 0.0)
        };
        assert_eq!(sel.update(10_000, &[far]), []);
        assert_eq!(sel.active_set(), "{west}");
    }

    #[test]
    fn with_no_sene_selected_the_search_ends_on_the_nearest_469() {
        let mut sel = Selection::new(Mode::Dynamic, senes());
        let far = Target {
            position_enu_m: [100.0, -200.0, 30.0],
            ..drone(0, 0.0)
        };
        let t = sel.update(0, &[far]);
        assert_eq!(
            t[0].line(),
            "active=searching->{east} obj=42 reason=track-confirmed"
        );
    }

    #[test]
    fn the_dwell_holds_a_change_for_2_s_469() {
        let mut sel = Selection::new(Mode::Dynamic, senes());
        // Confirmed at e = 35 (predicted 37, east 88.3 m away): west only.
        sel.update(0, &[drone(40_000, 0.0)]);
        // A still object at e = 41 is 84.5 m from east, within R - 5.
        let near_east = |e: f64| Target {
            position_enu_m: [e, 0.0, 30.0],
            velocity_enu_mps: [0.0; 3],
            object_id: 42,
        };
        // Within 2 s of the confirmation, east cannot be selected.
        assert_eq!(sel.update(1_999, &[near_east(41.0)]), []);
        let t = sel.update(2_000, &[near_east(41.0)]);
        assert_eq!(t[0].reason, Reason::PredictedEntry);
        // And it cannot be dropped again within 2 s, even out of range; west
        // is held by the object, so only east could go.
        assert_eq!(sel.update(3_999, &[near_east(0.0)]), []);
        assert_eq!(sel.update(4_000, &[near_east(0.0)])[0].reason, Reason::Exit);
    }

    #[test]
    fn several_objects_keep_every_sene_one_of_them_needs_469() {
        let mut sel = Selection::new(Mode::Dynamic, senes());
        let at = |id: u64, e: f64| Target {
            object_id: id,
            position_enu_m: [e, 0.0, 30.0],
            velocity_enu_mps: [0.0; 3],
        };
        let t = sel.update(0, &[at(1, 10.0), at(2, 110.0)]);
        assert_eq!(t[0].new, "{west,east}");
        // Object 2's track ends; east is no longer held, and its exit is
        // reported for object 2, the one that held it, not object 1.
        let t = sel.update(5_000, &[at(1, 10.0)]);
        assert_eq!(t[0].line(), "active={west,east}->{west} obj=2 reason=exit");
    }

    #[test]
    fn an_exit_is_reported_for_the_object_that_left_not_the_nearest_469() {
        let mut sel = Selection::new(Mode::Dynamic, senes());
        let at = |id: u64, e: f64, n: f64| Target {
            object_id: id,
            position_enu_m: [e, n, 30.0],
            velocity_enu_mps: [0.0; 3],
        };
        sel.update(0, &[at(1, 10.0, 0.0), at(2, 110.0, 0.0)]);
        sel.update(1_000, &[at(1, 10.0, 0.0), at(2, 110.0, 0.0)]);
        // Object 2 flies 200 m north, out of east's range and farther from
        // east than object 1 is: the exit is still object 2's.
        let t = sel.update(5_000, &[at(1, 10.0, 0.0), at(2, 120.0, 200.0)]);
        assert_eq!(t[0].line(), "active={west,east}->{west} obj=2 reason=exit");
    }

    #[test]
    fn with_two_objects_in_range_an_exit_names_the_nearer_469() {
        let mut sel = Selection::new(Mode::Dynamic, senes());
        let at = |id: u64, e: f64, n: f64| Target {
            object_id: id,
            position_enu_m: [e, n, 30.0],
            velocity_enu_mps: [0.0; 3],
        };
        // Both within east's 90 m (object 1 at 36 m, object 2 at 85 m); west
        // holds object 2 only.
        sel.update(0, &[at(1, 100.0, 0.0), at(2, 40.0, 0.0)]);
        sel.update(1_000, &[at(1, 100.0, 0.0), at(2, 40.0, 0.0)]);
        // Both leave east's range at once: the exit names the nearer one.
        let t = sel.update(5_000, &[at(1, 100.0, 300.0), at(2, 10.0, 0.0)]);
        assert_eq!(t[0].line(), "active={west,east}->{west} obj=1 reason=exit");
    }

    #[test]
    fn a_sene_selected_after_confirmation_exits_for_its_object_469() {
        let mut sel = Selection::new(Mode::Dynamic, senes());
        let at = |id: u64, e: f64| Target {
            object_id: id,
            position_enu_m: [e, 0.0, 30.0],
            velocity_enu_mps: [0.0; 3],
        };
        sel.update(0, &[at(1, 10.0)]);
        assert_eq!(sel.active_set(), "{west}");
        // Object 2 appears near east: east is selected for it...
        let t = sel.update(3_000, &[at(1, 10.0), at(2, 110.0)]);
        assert_eq!(
            t[0].line(),
            "active={west}->{west,east} obj=2 reason=predicted-entry"
        );
        // ...and when its track ends, east's exit is object 2's.
        let t = sel.update(6_000, &[at(1, 10.0)]);
        assert_eq!(t[0].line(), "active={west,east}->{west} obj=2 reason=exit");
    }

    #[test]
    fn static_selection_keeps_every_sene_and_never_changes_469() {
        let ts = fly(Mode::Static, 4, |_| 0.0);
        assert_eq!(ts, []);
        let mut sel = Selection::new(Mode::Static, senes());
        sel.update(0, &[drone(100_000, 0.0)]);
        assert_eq!(sel.active_set(), "{west,east}");
    }

    /// C5b2a: SEN2 hands over the live sessions' SenEs every tick. A SenE
    /// that sets up again keeps its state (the dwell too); a new one is
    /// active only while searching; one that expires leaves the set.
    #[test]
    fn the_sene_list_follows_the_sessions_469() {
        let all = senes();
        let mut sel = Selection::default();
        assert!(
            sel.selects("west"),
            "searching: a SenE setting up is active"
        );
        assert!(sel.set_senes(all.clone()).is_empty());
        assert_eq!(sel.active_set(), "{west,east}");
        let t = sel.update(4_000, &[drone(4_000, 0.0)]);
        assert_eq!(
            t[0].line(),
            "active=searching->{west} obj=42 reason=track-confirmed"
        );
        // The same SenEs again, in another order: nothing changes, and the
        // dwell from the confirmation still holds.
        assert!(sel
            .set_senes(all.iter().rev().cloned().collect())
            .is_empty());
        assert_eq!(sel.active_set(), "{west}");
        assert!(sel.dwelling("east", 5_999) && !sel.dwelling("east", 6_000));
        // A new SenE while tracking waits for the select test.
        let mut more = all.clone();
        more.push(SenE {
            id: "north".into(),
            position_enu_m: [15.0, 500.0, 10.0],
            sensing_range_m: 90.0,
        });
        assert!(sel.set_senes(more.clone()).is_empty());
        assert!(!sel.selects("north") && !sel.selects("gnb-new"));
        assert!(sel.selects("west"));
        assert!(sel.update(6_000, &[drone(6_000, 0.0)]).is_empty());
        assert_eq!(sel.active_set(), "{west}");
        // An inactive SenE expiring changes nothing.
        assert!(sel.set_senes(all.clone()).is_empty());
        assert_eq!(sel.active_set(), "{west}");
    }

    /// An active SenE expiring leaves the set (`sene-lost`); the last one
    /// expiring restarts the search over the SenEs left.
    #[test]
    fn an_active_sene_expiring_is_sene_lost_and_the_last_restarts_the_search_469() {
        let all = senes();
        let mut sel = Selection::new(Mode::Dynamic, all.clone());
        sel.update(4_000, &[drone(4_000, 0.0)]);
        // The drone between them: both active.
        let mid = Target {
            object_id: 42,
            position_enu_m: [60.0, 0.0, 30.0],
            velocity_enu_mps: [1.0, 0.0, 0.0],
        };
        sel.update(60_000, &[mid]);
        assert_eq!(sel.active_set(), "{west,east}");
        let east_only: Vec<SenE> = all.iter().filter(|s| s.id == "east").cloned().collect();
        let t = sel.set_senes(east_only);
        assert_eq!(t.len(), 1);
        assert_eq!(
            t[0].line(),
            "active={west,east}->{east} obj=- reason=sene-lost"
        );
        assert!(!sel.is_searching());
        assert!(!sel.holders.contains_key("west") && !sel.changed_ms.contains_key("west"));
        // West sets up again while tracking: it waits for the select test,
        // which it passes at once (no dwell left from before it expired).
        sel.set_senes(all.clone());
        assert!(!sel.selects("west"));
        let t = sel.update(60_100, &[mid]);
        assert_eq!(
            t[0].line(),
            "active={east}->{west,east} obj=42 reason=predicted-entry"
        );
        // Only west left, then none: the search restarts over the SenEs left.
        let west_only: Vec<SenE> = all.iter().filter(|s| s.id == "west").cloned().collect();
        sel.update(100_000, &[drone(100_000, 0.0)]);
        assert_eq!(sel.active_set(), "{east}");
        let t = sel.set_senes(west_only);
        assert_eq!(
            t[0].line(),
            "active={east}->searching obj=- reason=sene-lost"
        );
        assert!(sel.is_searching() && sel.selects("west") && sel.selects("any"));
        assert!(sel.changed_ms.is_empty() && sel.holders.is_empty());
    }

    /// Every session gone while a track is still confirmed: senfd keeps
    /// searching (an empty set is never decided), and the first SenE that
    /// sets up is active at once.
    #[test]
    fn with_no_sene_a_confirmed_track_keeps_the_search_469() {
        let mut sel = Selection::default();
        assert!(sel.update(4_000, &[drone(4_000, 0.0)]).is_empty());
        assert!(sel.is_searching());
        let far = SenE {
            id: "far".into(),
            position_enu_m: [900.0, 0.0, 10.0],
            sensing_range_m: 90.0,
        };
        assert!(sel.set_senes(vec![far]).is_empty());
        assert!(sel.is_active("far"));
        let t = sel.update(4_050, &[drone(4_050, 0.0)]);
        assert_eq!(
            t[0].line(),
            "active=searching->{far} obj=42 reason=track-confirmed"
        );
    }

    /// Static selection: whatever sets up is active, and nothing changes.
    #[test]
    fn static_selection_takes_every_sene_and_never_changes_469() {
        let all = senes();
        let mut sel = Selection::new(Mode::Static, Vec::new());
        assert!(sel.set_senes(all.clone()).is_empty());
        assert!(sel.update(4_000, &[drone(4_000, 0.0)]).is_empty());
        assert_eq!(sel.active_set(), "{west,east}");
        assert!(sel.selects("west") && sel.selects("new"));
        assert!(sel.set_senes(all[..1].to_vec()).is_empty());
        assert_eq!(sel.active_set(), "{east}");
        assert_eq!(sel.mode(), Mode::Static);
    }

    /// The published state is [`Selection::state`]: `searching` until a
    /// decision, then the set; static mode publishes its set.
    #[test]
    fn the_active_set_publishes_the_rendered_set_469() {
        let p = ActiveSet::default();
        assert_eq!(p.get(), "");
        let mut sel = Selection::new(Mode::Dynamic, senes());
        assert_eq!(sel.active_set(), "{west,east}");
        p.set(sel.state());
        assert_eq!(p.get(), SEARCHING);
        sel.update(4_000, &[drone(4_000, 0.0)]);
        p.set(sel.state());
        assert_eq!(p.get(), "{west}");
        // Static mode never searches in the published sense: always its set.
        p.set(Selection::new(Mode::Static, senes()).state());
        assert_eq!(p.get(), "{west,east}");
    }

    fn ids(v: &[&str]) -> BTreeSet<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    /// #3100: by coverage every SenE covering a requested area stays active
    /// whatever is tracked; the others are active for an object only.
    #[test]
    fn coverage_keeps_the_senes_of_the_requested_areas_3100() {
        let mut all = senes();
        all.push(SenE {
            id: "far".into(),
            position_enu_m: [900.0, 0.0, 10.0],
            sensing_range_m: 90.0,
        });
        let mut sel = Selection::new(Mode::Coverage, Vec::new());
        assert!(sel.selects("new"), "until the next update decides");
        assert!(sel.set_senes(all).is_empty());
        // No area known: every SenE.
        let t = sel.update_covering(0, &[], None);
        assert_eq!(t.len(), 1);
        assert_eq!(sel.state(), "{west,east,far}");
        // Both areas requested; the object is near west only.
        let both = ids(&["west", "east"]);
        let object = drone(4_000, 0.0);
        let t = sel.update_covering(1_000, &[object], Some(&both));
        assert_eq!(
            t.iter().map(Transition::line).collect::<Vec<_>>(),
            ["active={west,east,far}->{west,east} obj=- reason=area-coverage"]
        );
        assert!(!sel.selects("far"));
        for ms in [2_000, 10_000, 60_000] {
            assert!(sel.update_covering(ms, &[object], Some(&both)).is_empty());
        }
        // The last object gone changes nothing: there is no search.
        assert!(sel.update_covering(61_000, &[], Some(&both)).is_empty());
        assert_eq!(sel.state(), "{west,east}");
    }

    /// #3100: a tracked object keeps a SenE its area no longer needs, and adds
    /// one that covers no requested area, until it leaves.
    #[test]
    fn coverage_adds_senes_for_a_tracked_object_3100() {
        let mut sel = Selection::new(Mode::Coverage, senes());
        let west = ids(&["west"]);
        sel.update_covering(0, &[], Some(&west));
        assert_eq!(sel.state(), "{west}");
        let t = sel.update_covering(1_000, &[drone(100_000, 0.0)], Some(&west));
        assert_eq!(t.len(), 1);
        assert_eq!(
            (t[0].reason, sel.state()),
            (Reason::PredictedEntry, "{west,east}".into())
        );
        assert!(
            sel.update_covering(1_100, &[], Some(&west)).is_empty(),
            "dwell"
        );
        let t = sel.update_covering(3_000, &[], Some(&west));
        assert_eq!(t.len(), 1);
        assert_eq!((t[0].reason, t[0].object_id), (Reason::Exit, Some(42)));
        assert_eq!(sel.state(), "{west}");
        // The area moves away from a SenE that holds an object: it stays.
        let none = ids(&[]);
        let near = drone(4_000, 0.0);
        sel.update_covering(10_000, &[near], Some(&west));
        assert!(sel.update_covering(11_000, &[near], Some(&none)).is_empty());
        assert_eq!(
            sel.update_covering(12_000, &[], Some(&none))[0].reason,
            Reason::Exit
        );
        assert_eq!(sel.state(), "{}");
        // A lost session leaves the set, and no search starts.
        sel.update_covering(20_000, &[], Some(&west));
        let t = sel.set_senes(senes()[..1].to_vec());
        assert_eq!(t[0].reason, Reason::SeneLost);
        assert_eq!((sel.state(), sel.is_searching()), ("{}".into(), false));
    }
}
