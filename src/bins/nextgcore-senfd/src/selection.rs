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
//! `SENF selection active=<old>-><new> obj=<o> reason=<r>`. A set is written
//! west to east (by e, then n, then id), so the story's sets read `{west}`,
//! `{west,east}`, `{east}` whatever order the SenEs set up in.
//!
//! Mode `static-selection` (a demo control) keeps every SenE active and never
//! changes.

#![cfg_attr(not(test), allow(dead_code))] // nextgsim#469 C5b2 wires it to SEN2

use crate::tracker::linalg::V3;
use crate::tracker::SenE;
use std::collections::{BTreeMap, BTreeSet};

/// How far ahead the select test looks, ms.
pub const PREDICT_MS: u64 = 2_000;
/// The select test's margin inside the sensing range, metres.
pub const SELECT_MARGIN_M: f64 = 5.0;
/// How long a SenE that changed keeps its state, ms.
pub const DWELL_MS: u64 = 2_000;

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
}

impl Reason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TrackConfirmed => "track-confirmed",
            Self::PredictedEntry => "predicted-entry",
            Self::Exit => "exit",
            Self::TrackLost => "track-lost",
        }
    }
}

/// One change of the active set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transition {
    /// The sets before and after, rendered west to east (`{west,east}`).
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
    Dynamic,
    Static,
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

impl Selection {
    /// Searching, every SenE active.
    pub fn new(mode: Mode, mut senes: Vec<SenE>) -> Self {
        senes.sort_by(|a, b| {
            a.position_enu_m[0]
                .total_cmp(&b.position_enu_m[0])
                .then(a.position_enu_m[1].total_cmp(&b.position_enu_m[1]))
                .then(a.id.cmp(&b.id))
        });
        let active = senes.iter().map(|s| s.id.clone()).collect();
        Self {
            mode,
            senes,
            searching: true,
            active,
            changed_ms: BTreeMap::new(),
            holders: BTreeMap::new(),
        }
    }

    pub fn is_active(&self, sene_id: &str) -> bool {
        self.active.contains(sene_id)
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

    /// Update with the confirmed objects at `now_ms` and return the changes,
    /// exits before entries.
    pub fn update(&mut self, now_ms: u64, targets: &[Target]) -> Vec<Transition> {
        if self.mode == Mode::Static {
            return Vec::new();
        }
        let mut out = Vec::new();
        if targets.is_empty() {
            if !self.searching {
                let old = self.active_set();
                self.searching = true;
                self.active = self.senes.iter().map(|s| s.id.clone()).collect();
                self.changed_ms.clear();
                self.holders.clear();
                out.push(Transition {
                    old,
                    new: self.active_set(),
                    object_id: None,
                    reason: Reason::TrackLost,
                });
            }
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
            let old = self.active_set();
            self.searching = false;
            self.active = set;
            for s in &self.senes {
                self.changed_ms.insert(s.id.clone(), now_ms);
            }
            self.note_holders(targets);
            out.push(Transition {
                old,
                new: self.active_set(),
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
            let old = self.active_set();
            self.active.remove(&id);
            let obj = self.holders.remove(&id);
            self.changed_ms.insert(id, now_ms);
            out.push(Transition {
                old,
                new: self.active_set(),
                object_id: obj,
                reason: Reason::Exit,
            });
        }
        // Entries: an inactive SenE the predicted test selects.
        for (id, obj) in wanted {
            if self.active.contains(&id) || self.dwelling(&id, now_ms) {
                continue;
            }
            let old = self.active_set();
            self.active.insert(id.clone());
            self.changed_ms.insert(id, now_ms);
            out.push(Transition {
                old,
                new: self.active_set(),
                object_id: Some(obj),
                reason: Reason::PredictedEntry,
            });
        }
        self.note_holders(targets);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The d442a SenEs (team-lead decision 2026-12-19, whole metres as the
    /// gNB's `sim_position`): west (0, 22, 10) and east (120, −22, 10),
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
                "active={west,east}->{west} obj=42 reason=track-confirmed",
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
            "active={west}->{west,east} obj=- reason=track-lost"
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
            "active={west,east}->{east} obj=42 reason=track-confirmed"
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
}
