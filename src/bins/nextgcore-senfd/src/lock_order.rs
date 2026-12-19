//! senfd's lock order, checked in debug builds.
//!
//! The locks that nest are taken in one order only:
//! [`Rank::Sen2State`] → [`Rank::NsenfSubs`] → [`Rank::Tracking`] →
//! [`Rank::Verdicts`]. SEN2 asks Nsenf whether sensing is wanted while holding
//! its state; Nsenf (C4b) may read the tracker's objects while holding its
//! subscriptions; the tracker's pipeline calls nothing but the verdicts; the
//! rolling verdicts (nextgsim#451) call nothing, and SEN2 reads them for a
//! `HINT` while holding its state. Nothing takes SEN2's state after the
//! tracker: HINTs are queued only after the tick has released it. A lock taken while one of equal or higher rank is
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
    Verdicts = 3,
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
             Tracking, Verdicts from bit 0): see lock_order.rs"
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
        let (a, b, c, d) = (Mutex::new(1), Mutex::new(2), Mutex::new(3), Mutex::new(4));
        let ga = lock(&a, Rank::Sen2State);
        let gb = lock(&b, Rank::NsenfSubs);
        let gc = lock(&c, Rank::Tracking);
        let gd = lock(&d, Rank::Verdicts);
        assert_eq!(*ga + *gb + *gc + *gd, 10);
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
}
