//! NAS-level congestion control posture (TS 24.501 §5.3.9)
//!
//! The AMF's only NAS-level overload defence is to reject a request with 5GMM cause #22
//! ("congestion") and a T3346 back-off, so the UE waits instead of retrying immediately.
//! Without it a congested core cannot shed load gracefully: every refused UE comes
//! straight back.
//!
//! # What counts as congested
//!
//! Two independent sources, either sufficient:
//!
//! - **Occupancy.** The registered-UE count against `AMF_NAS_CONGESTION_THRESHOLD`.
//!   `0`, the default, means never — so the shipped behaviour is unchanged.
//! - **An operator declaration.** `AMF_NAS_CONGESTION=1` forces the posture on, for a
//!   drill or while a real overload is being investigated by hand.
//!
//! Both are runtime values, not cargo features: a feature-gated congestion path would
//! sit outside `cargo test --workspace`, which is this repo's CI gate, and so would ship
//! uncompiled.
//!
//! # The back-off
//!
//! "The AMF should select the value for the timer T3346 for the rejected UEs so that
//! timeouts are not synchronised" (§5.3.9). So each UE gets a random one of the values around
//! `AMF_T3346_SECS` that the IE can hold, at most `AMF_T3346_SPREAD_PERCENT` away.

use std::sync::atomic::{AtomicBool, Ordering};

/// Operator-forced congestion, independent of occupancy.
static FORCED: AtomicBool = AtomicBool::new(false);

/// The ONE lock over this module's process-global posture and the environment variables
/// it reads.
///
/// Declared here, beside the state it guards, so tests in OTHER modules take the same one
/// — `ngap_path`'s congestion test forces the posture too, and a lock private to this
/// file's `mod tests` could not order against it. #346 is the same defect in nssfd: three
/// guards over one global, none of which ordered against the others.
#[cfg(test)]
pub(crate) static CONGESTION_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Serialise on [`CONGESTION_TEST_LOCK`] and hand the caller a known-clean posture.
#[cfg(test)]
pub(crate) async fn congestion_test_guard() -> CongestionTestGuard {
    reset_congestion_posture(CONGESTION_TEST_LOCK.lock().await)
}

/// [`congestion_test_guard`] for a synchronous `#[test]` (outside any runtime).
#[cfg(test)]
pub(crate) fn congestion_test_guard_blocking() -> CongestionTestGuard {
    reset_congestion_posture(CONGESTION_TEST_LOCK.blocking_lock())
}

#[cfg(test)]
thread_local! {
    /// #2008: whether this thread holds [`CONGESTION_TEST_LOCK`] through a
    /// [`CongestionTestGuard`]. Only such a thread sees the posture a test set.
    static OWNS_POSTURE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Tests (#2008): the posture is process-global, but its readers are every
/// registration handler, in hundreds of tests that never take the lock. While one
/// test forced congestion (or set `AMF_NAS_CONGESTION_THRESHOLD=10`, which every
/// suite's leftover UEs exceed), a sibling's Registration Update was refused with
/// 5GMM #22 instead of accepted. So in a test build the posture is seen only on the
/// thread that holds this guard, which is the test's own: a `#[tokio::test]` body
/// runs on the thread that calls `block_on`, and so do the handlers it awaits.
/// Every other thread sees the shipped default (not congested).
#[cfg(test)]
pub(crate) struct CongestionTestGuard {
    _lock: tokio::sync::MutexGuard<'static, ()>,
}

#[cfg(test)]
impl Drop for CongestionTestGuard {
    fn drop(&mut self) {
        OWNS_POSTURE.with(|o| o.set(false));
    }
}

/// Tests (#2008): whether this thread may see the configured posture.
#[cfg(test)]
fn sees_posture() -> bool {
    OWNS_POSTURE.with(std::cell::Cell::get)
}

#[cfg(not(test))]
fn sees_posture() -> bool {
    true
}

#[cfg(test)]
fn reset_congestion_posture(guard: tokio::sync::MutexGuard<'static, ()>) -> CongestionTestGuard {
    set_forced(false);
    std::env::remove_var("AMF_NAS_CONGESTION");
    std::env::remove_var("AMF_NAS_CONGESTION_THRESHOLD");
    std::env::remove_var("AMF_T3346_SECS");
    std::env::remove_var("AMF_T3346_SPREAD_PERCENT");
    OWNS_POSTURE.with(|o| o.set(true));
    CongestionTestGuard { _lock: guard }
}

/// Default T3346 when congestion is active and `AMF_T3346_SECS` is unset.
///
/// 60 s: long enough to matter as load shedding, short enough that a UE refused during a
/// transient is not stranded. TS 24.501 fixes no value.
const DEFAULT_T3346_SECS: u64 = 60;

/// How far from the configured value T3346 may be, in percent of it, when
/// `AMF_T3346_SPREAD_PERCENT` is unset.
const DEFAULT_T3346_SPREAD_PERCENT: u64 = 25;

/// Force the congestion posture on or off (operator declaration / tests).
///
/// Returns the previous value, so a test can restore it and not leak the posture into
/// its siblings — this is process-global state.
pub fn set_forced(active: bool) -> bool {
    FORCED.swap(active, Ordering::SeqCst)
}

/// Whether an operator has forced the posture on.
pub fn is_forced() -> bool {
    if !sees_posture() {
        return false;
    }
    FORCED.load(Ordering::SeqCst) || env_flag("AMF_NAS_CONGESTION")
}

/// The registered-UE count above which the AMF declares NAS congestion.
///
/// `None` when unset or 0 — congestion by occupancy is off, which is the shipped default.
pub fn occupancy_threshold() -> Option<usize> {
    if !sees_posture() {
        return None;
    }
    match std::env::var("AMF_NAS_CONGESTION_THRESHOLD") {
        Ok(raw) => match raw.trim().parse::<usize>() {
            Ok(0) => None,
            Ok(v) => Some(v),
            Err(e) => {
                log::warn!(
                    "AMF_NAS_CONGESTION_THRESHOLD={raw:?} is not a UE count ({e}); \
                     congestion by occupancy stays off"
                );
                None
            }
        },
        Err(_) => None,
    }
}

/// Whether the AMF is currently under NAS-level congestion, given `registered_ues`.
///
/// The count is passed in rather than read here so this stays a pure decision: the
/// caller already holds the context lock, and taking it again inside would invert a lock
/// order for no reason.
pub fn is_active(registered_ues: usize) -> bool {
    if is_forced() {
        return true;
    }
    occupancy_threshold().is_some_and(|threshold| registered_ues >= threshold)
}

/// The T3346 back-off in seconds for one more UE that is refused: a random one of
/// [`backoff_choices`].
pub fn backoff_secs() -> u64 {
    let choices = backoff_choices(configured_backoff_secs(), spread_percent());
    let random = u64::from(crate::context::generate_random_tmsi());
    choices[(random % choices.len() as u64) as usize]
}

/// The values, in seconds, that a GPRS timer 2 can have (TS 24.008 §10.5.7.4) and that are at
/// most `percent` of `configured` away from it. `configured` alone when there is none, and for
/// 0, which deactivates the timer.
fn backoff_choices(configured: u64, percent: u64) -> Vec<u64> {
    let away = configured.saturating_mul(percent) / 100;
    let in_range = |secs: &u64| configured.abs_diff(*secs) <= away;
    let of_unit = |secs: u64| (1..=31u64).map(move |ticks| ticks * secs);
    let mut choices: Vec<u64> = [2, 60, 360]
        .into_iter()
        .flat_map(of_unit)
        .filter(in_range)
        .collect();
    choices.sort_unstable();
    choices.dedup();
    if choices.is_empty() || configured == 0 {
        return vec![configured];
    }
    choices
}

/// `AMF_T3346_SPREAD_PERCENT`: 0, for no spread, to 100.
fn spread_percent() -> u64 {
    let Ok(raw) = std::env::var("AMF_T3346_SPREAD_PERCENT") else {
        return DEFAULT_T3346_SPREAD_PERCENT;
    };
    match raw.trim().parse::<u64>() {
        Ok(percent) if percent <= 100 => percent,
        _ => {
            log::warn!(
                "AMF_T3346_SPREAD_PERCENT={raw:?} is not a number from 0 to 100; using \
                 {DEFAULT_T3346_SPREAD_PERCENT}"
            );
            DEFAULT_T3346_SPREAD_PERCENT
        }
    }
}

/// The value T3346 is spread around.
fn configured_backoff_secs() -> u64 {
    match std::env::var("AMF_T3346_SECS") {
        Ok(raw) => match raw.trim().parse::<u64>() {
            Ok(v) => v,
            Err(e) => {
                log::warn!(
                    "AMF_T3346_SECS={raw:?} is not a number of seconds ({e}); using \
                     {DEFAULT_T3346_SECS}s"
                );
                DEFAULT_T3346_SECS
            }
        },
        Err(_) => DEFAULT_T3346_SECS,
    }
}

/// The traffic reduction to ask gNBs for in an NGAP Overload Start while congested.
pub fn ngap_reduce_percent() -> u8 {
    std::env::var("AMF_OVERLOAD_REDUCE_PERCENT")
        .ok()
        .and_then(|raw| raw.trim().parse::<u8>().ok())
        .map(|v| v.min(100))
        .unwrap_or(50)
}

fn env_flag(var: &str) -> bool {
    std::env::var(var)
        .map(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes" | "on"))
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    use super::congestion_test_guard_blocking as guard;

    #[test]
    fn the_shipped_default_is_never_congested() {
        let _g = guard();
        assert!(!is_active(0));
        assert!(
            !is_active(1_000_000),
            "with no threshold configured, no occupancy is congestion"
        );
    }

    #[test]
    fn occupancy_crosses_at_the_threshold_not_past_it() {
        let _g = guard();
        std::env::set_var("AMF_NAS_CONGESTION_THRESHOLD", "10");
        assert!(!is_active(9));
        assert!(is_active(10), "the threshold itself is congested");
        assert!(is_active(11));
        std::env::remove_var("AMF_NAS_CONGESTION_THRESHOLD");
    }

    #[test]
    fn a_forced_posture_ignores_occupancy() {
        let _g = guard();
        let previous = set_forced(true);
        assert!(is_active(0), "a declaration does not need a UE count");
        set_forced(previous);
        assert!(!is_active(0));
    }

    /// #2008: a posture a test sets is seen by that test's thread only. Before, a
    /// sibling's registration handler on another thread read the forced posture (or
    /// the threshold of 10, which a suite's leftover UEs always exceed) and refused a
    /// Registration Update with 5GMM #22: the 4-byte Reject behind
    /// `a_later_update_without_session_ies_clears_earlier_ones` and its neighbours.
    ///
    /// REVERT-VERIFIED: with `sees_posture` true on every thread, the sibling thread
    /// is congested.
    #[test]
    fn a_tests_posture_is_not_seen_by_its_siblings_2008() {
        let _g = guard();
        let previous = set_forced(true);
        std::env::set_var("AMF_NAS_CONGESTION_THRESHOLD", "10");
        assert!(is_active(0), "the test that forced it is congested");
        let sibling = std::thread::spawn(|| (is_forced(), is_active(1_000_000)))
            .join()
            .expect("sibling");
        assert_eq!(
            sibling,
            (false, false),
            "a sibling test's thread sees the shipped default"
        );
        std::env::remove_var("AMF_NAS_CONGESTION_THRESHOLD");
        set_forced(previous);
    }

    #[test]
    fn an_unparseable_threshold_leaves_congestion_off() {
        let _g = guard();
        std::env::set_var("AMF_NAS_CONGESTION_THRESHOLD", "lots");
        assert!(
            !is_active(1_000_000),
            "a typo must not silently enable load shedding"
        );
        std::env::remove_var("AMF_NAS_CONGESTION_THRESHOLD");
    }

    /// Each value can be sent, is in the range, and is there once.
    #[test]
    fn the_back_off_is_one_of_the_values_in_the_range_2812() {
        let even = |from: u64, to: u64| (from..=to).step_by(2).collect::<Vec<_>>();
        for (configured, percent, expected) in [
            (60, 25, even(46, 62)),
            (60, 100, [even(2, 62), vec![120]].concat()),
            (60, 0, vec![60]),
            (600, 25, vec![480, 540, 600, 660, 720]),
            (3600, 10, vec![3240, 3600, 3960]),
            // More than the timer can have, less than it, and a deactivated one.
            (11_160, 5, vec![10_800, 11_160]),
            (100_000, 25, vec![100_000]),
            (1, 50, vec![1]),
            (0, 100, vec![0]),
        ] {
            let choices = backoff_choices(configured, percent);
            assert_eq!(choices, expected, "{configured} s, {percent} %");
        }
        for secs in backoff_choices(3600, 100) {
            assert!(
                crate::gmm_build::encode_gprs_timer2_seconds(secs).is_some(),
                "{secs}"
            );
        }
    }

    #[test]
    fn an_unusable_spread_is_the_default_2812() {
        let _g = guard();
        assert_eq!(spread_percent(), DEFAULT_T3346_SPREAD_PERCENT);
        for (raw, expected) in [
            ("0", 0),
            (" 100 ", 100),
            ("101", DEFAULT_T3346_SPREAD_PERCENT),
            ("-1", DEFAULT_T3346_SPREAD_PERCENT),
            ("ten", DEFAULT_T3346_SPREAD_PERCENT),
        ] {
            std::env::set_var("AMF_T3346_SPREAD_PERCENT", raw);
            assert_eq!(spread_percent(), expected, "{raw:?}");
        }
        std::env::remove_var("AMF_T3346_SPREAD_PERCENT");
    }

    #[test]
    fn the_backoff_is_configurable_and_defaults() {
        let _g = guard();
        assert_eq!(configured_backoff_secs(), DEFAULT_T3346_SECS);
        std::env::set_var("AMF_T3346_SECS", "600");
        assert_eq!(configured_backoff_secs(), 600);
        std::env::set_var("AMF_T3346_SECS", "not-a-number");
        assert_eq!(
            configured_backoff_secs(),
            DEFAULT_T3346_SECS,
            "an unparseable value falls back rather than becoming 0, which would mean \
             'deactivated' on the wire"
        );
        std::env::remove_var("AMF_T3346_SECS");
    }
}
