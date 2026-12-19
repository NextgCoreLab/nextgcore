//! senfd's lock order, checked in debug builds.
//!
//! The locks that nest are taken in one order only:
//! [`Rank::Sen2State`] → [`Rank::NsenfSubs`] → [`Rank::Tracking`] →
//! [`Rank::Selection`] → [`Rank::Verdicts`]. SEN2 asks Nsenf whether sensing
//! is wanted while holding its state, and reads the tracker's objects there
//! for SenE selection; a hook Nsenf calls under its subscriptions may read the
//! tracker's objects; the tracker's pipeline calls nothing but the verdicts.
//! Nsenf's own S-P read, `Tracking::report`, is taken before the
//! subscriptions and never under any of these locks (C4b2): it checks that
//! with [`assert_none_held`]. The published active set
//! ([`crate::selection::ActiveSet`]) is a leaf in use: SEN2 writes it under
//! its state, validation reads it under Nsenf's subscriptions, and nothing is
//! taken while it is held. The rolling verdicts (nextgsim#451) rank last and
//! call nothing; SEN2 reads them for a `HINT` while holding its state. Nothing
//! takes SEN2's state after the tracker: HINTs are queued only after the tick
//! has released it. A lock taken while one of equal or higher rank is
//! held on the same thread is the start of a deadlock: in a debug build (every
//! test) [`lock`] panics there, naming both, instead of waiting for the race
//! that would hang. Release builds only lock.
//!
//! The guards are `!Send` (a `MutexGuard` inside), so they never cross an
//! `.await` onto another thread, and the per-thread record stays true.

use std::ops::{Deref, DerefMut};
use std::sync::{Mutex, MutexGuard};

/// A lock's place in the order: a lower rank is taken first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rank {
    Sen2State = 0,
    NsenfSubs = 1,
    Tracking = 2,
    Selection = 3,
    Verdicts = 4,
}

#[cfg(debug_assertions)]
thread_local! {
    /// One bit per rank held by this thread.
    static HELD: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
}

/// A `MutexGuard` that records its rank while it lives.
pub struct Ordered<'a, T> {
    guard: MutexGuard<'a, T>,
    #[cfg(debug_assertions)]
    rank: Rank,
}

/// Lock `m`, which has `rank` in the order (a poisoned lock is taken over, as
/// everywhere in senfd). Debug builds panic on an order violation.
pub fn lock<T>(m: &Mutex<T>, rank: Rank) -> Ordered<'_, T> {
    #[cfg(not(debug_assertions))]
    let _ = rank;
    #[cfg(debug_assertions)]
    HELD.with(|h| {
        let held = h.get();
        assert!(
            held >> (rank as u8) == 0,
            "lock order: {rank:?} taken while holding {held:#07b} (Sen2State, NsenfSubs, \
             Tracking, Selection, Verdicts from bit 0): see lock_order.rs"
        );
        h.set(held | 1 << (rank as u8));
    });
    Ordered {
        guard: m.lock().unwrap_or_else(|e| e.into_inner()),
        #[cfg(debug_assertions)]
        rank,
    }
}

/// Panic in a debug build when this thread holds any ranked lock: `what` is a
/// call that must not nest under one. Release builds check nothing.
pub fn assert_none_held(what: &str) {
    #[cfg(not(debug_assertions))]
    let _ = what;
    #[cfg(debug_assertions)]
    HELD.with(|h| {
        let held = h.get();
        assert!(
            held == 0,
            "lock order: {what} called while holding {held:#07b} (Sen2State, NsenfSubs, \
             Tracking, Selection, Verdicts from bit 0): see lock_order.rs"
        );
    });
}

/// The ranks this thread holds, bit `rank` each (debug builds; tests use it
/// to pin what a callback runs under).
#[cfg(all(test, debug_assertions))]
pub fn held() -> u8 {
    HELD.with(|h| h.get())
}

impl<T> Drop for Ordered<'_, T> {
    fn drop(&mut self) {
        #[cfg(debug_assertions)]
        HELD.with(|h| h.set(h.get() & !(1 << (self.rank as u8))));
    }
}

impl<T> Deref for Ordered<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.guard
    }
}

impl<T> DerefMut for Ordered<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.guard
    }
}

#[cfg(all(test, debug_assertions))]
mod tests {
    use super::*;

    #[test]
    fn the_order_is_allowed_in_any_release_order() {
        let (a, b, c, s, d) = (
            Mutex::new(1),
            Mutex::new(2),
            Mutex::new(3),
            Mutex::new(4),
            Mutex::new(5),
        );
        let ga = lock(&a, Rank::Sen2State);
        let gb = lock(&b, Rank::NsenfSubs);
        let gc = lock(&c, Rank::Tracking);
        let gs = lock(&s, Rank::Selection);
        let gd = lock(&d, Rank::Verdicts);
        assert_eq!(*ga + *gb + *gc + *gs + *gd, 15);
        drop(gs);
        drop(gd);
        drop(ga); // not LIFO
        drop(gc);
        let gc = lock(&c, Rank::Tracking);
        drop(gb);
        drop(gc);
        let _again = lock(&a, Rank::Sen2State);
    }

    #[test]
    #[should_panic(expected = "lock order: Sen2State taken while holding")]
    fn sen2_under_the_tracker_panics() {
        let (a, c) = (Mutex::new(()), Mutex::new(()));
        let _t = lock(&c, Rank::Tracking);
        let _s = lock(&a, Rank::Sen2State);
    }

    #[test]
    fn the_published_active_set_is_a_leaf_below_every_other_lock_469() {
        let (a, b, c, d) = (
            Mutex::new(()),
            Mutex::new(()),
            Mutex::new(()),
            Mutex::new(()),
        );
        let _s = lock(&a, Rank::Sen2State);
        let _n = lock(&b, Rank::NsenfSubs);
        let _t = lock(&c, Rank::Tracking);
        let _p = lock(&d, Rank::Selection);
    }

    #[test]
    #[should_panic(expected = "lock order: Sen2State taken while holding")]
    fn sen2_under_the_published_active_set_panics_469() {
        let (a, d) = (Mutex::new(()), Mutex::new(()));
        let _p = lock(&d, Rank::Selection);
        let _s = lock(&a, Rank::Sen2State);
    }

    #[test]
    #[should_panic(expected = "lock order: NsenfSubs taken while holding")]
    fn nsenf_under_the_published_active_set_panics_469() {
        let (b, d) = (Mutex::new(()), Mutex::new(()));
        let _p = lock(&d, Rank::Selection);
        let _n = lock(&b, Rank::NsenfSubs);
    }

    #[test]
    fn none_held_passes_with_nothing_held_and_after_a_release() {
        assert_none_held("nothing");
        let m = Mutex::new(());
        drop(lock(&m, Rank::Tracking));
        assert_none_held("after a release");
    }

    #[test]
    #[should_panic(expected = "lock order: x called while holding 0b00001")]
    fn none_held_panics_under_any_lock() {
        let m = Mutex::new(());
        let _g = lock(&m, Rank::Sen2State);
        assert_none_held("x");
    }

    /// The published active set too: `Tracking::report` is never read while
    /// selection's state is held.
    #[test]
    #[should_panic(expected = "lock order: report called while holding 0b01000")]
    fn none_held_panics_under_the_published_active_set_469() {
        let m = Mutex::new(());
        let _g = lock(&m, Rank::Selection);
        assert_none_held("report");
    }

    #[test]
    #[should_panic(expected = "lock order: NsenfSubs taken while holding")]
    fn the_same_rank_twice_panics() {
        let (a, b) = (Mutex::new(()), Mutex::new(()));
        let _x = lock(&a, Rank::NsenfSubs);
        let _y = lock(&b, Rank::NsenfSubs);
    }

    #[test]
    #[should_panic(expected = "lock order: Tracking taken while holding")]
    fn the_tracker_under_the_verdicts_panics() {
        let (c, d) = (Mutex::new(()), Mutex::new(()));
        let _v = lock(&d, Rank::Verdicts);
        let _t = lock(&c, Rank::Tracking);
    }

    /// The verdicts rank after selection's published set (nextgsim#451 N2b
    /// after #2502): the set under the verdicts is an inversion, shown with
    /// the Verdicts bit.
    #[test]
    #[should_panic(expected = "lock order: Selection taken while holding 0b10000")]
    fn selection_under_the_verdicts_panics() {
        let (s, d) = (Mutex::new(()), Mutex::new(()));
        let _v = lock(&d, Rank::Verdicts);
        let _s = lock(&s, Rank::Selection);
    }
}
