//! senfd's lock order, checked in debug builds.
//!
//! The locks that nest are taken in one order only:
//! [`Rank::Sen2State`] → [`Rank::NsenfSubs`] → [`Rank::Tracking`] →
//! [`Rank::Selection`]. SEN2 asks Nsenf whether sensing is wanted while
//! holding its state, and reads the tracker's objects there for SenE
//! selection; Nsenf (C4b) may read the tracker's objects while holding its
//! subscriptions; the tracker's pipeline calls nothing. The published active
//! set ([`crate::selection::ActiveSet`]) is a leaf: SEN2 writes it under its
//! state, validation reads it under Nsenf's subscriptions, and nothing is
//! taken while it is held. A lock taken while one of equal or higher rank is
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
            "lock order: {rank:?} taken while holding {held:#06b} (Sen2State, NsenfSubs, \
             Tracking, Selection from bit 0): see lock_order.rs"
        );
        h.set(held | 1 << (rank as u8));
    });
    Ordered {
        guard: m.lock().unwrap_or_else(|e| e.into_inner()),
        #[cfg(debug_assertions)]
        rank,
    }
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
        let (a, b, c) = (Mutex::new(1), Mutex::new(2), Mutex::new(3));
        let ga = lock(&a, Rank::Sen2State);
        let gb = lock(&b, Rank::NsenfSubs);
        let gc = lock(&c, Rank::Tracking);
        assert_eq!(*ga + *gb + *gc, 6);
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
    #[should_panic(expected = "lock order: NsenfSubs taken while holding")]
    fn the_same_rank_twice_panics() {
        let (a, b) = (Mutex::new(()), Mutex::new(()));
        let _x = lock(&a, Rank::NsenfSubs);
        let _y = lock(&b, Rank::NsenfSubs);
    }
}
