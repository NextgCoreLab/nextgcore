//! Per-endpoint circuit breaker for SCP forwarding (scpd-#102).
//!
//! The SCP keeps one breaker per producer authority (`scheme://host:port`) and
//! consults it in [`crate::proxy::ScpProxy::forward_once`]: an Open circuit
//! short-circuits to `503` without contacting the producer, so a flapping or
//! down backend cannot amplify latency across every consumer. A transport
//! failure or an overload answer records a failure (see
//! `crate::proxy::shows_overload`); anything else records a success. When the consumer gives
//! up first, the SCP finds out whether the producer can be reached at all. After
//! `open_timeout` the breaker admits one probe at a time (HalfOpen), closing again
//! after enough consecutive successes.
//!
//! This is the standard closed → open → half-open state machine. It replaces
//! the former aspirational "service mesh sidecar" module, whose routing modes
//! and endpoint-health aggregator were never wired into the request path.

use std::time::{Duration, Instant};

/// Circuit breaker state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitState {
    /// Normal operation — requests flow.
    Closed,
    /// Recovery probe window after the open timeout — one request at a time.
    HalfOpen,
    /// Tripped — requests are rejected until the open timeout elapses.
    Open,
}

/// How a request was admitted. Its result is recorded with this.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// Through a closed circuit.
    Normal,
    /// As the probe of a half-open circuit.
    Probe,
}

/// A circuit breaker for a single endpoint.
#[derive(Debug, Clone)]
pub struct CircuitBreaker {
    /// Current state.
    pub state: CircuitState,
    /// Consecutive failure count (in Closed).
    pub failure_count: u32,
    /// Failures required to trip Closed → Open.
    pub failure_threshold: u32,
    /// Consecutive successes accrued in HalfOpen.
    pub half_open_success: u32,
    /// Successes required to close from HalfOpen.
    pub half_open_threshold: u32,
    /// How long to stay Open before admitting a probe.
    pub open_timeout: Duration,
    /// When the circuit was opened.
    pub opened_at: Option<Instant>,
    /// Whether a probe is on its way.
    probing: bool,
    /// Whether somebody finds out if the endpoint can be reached.
    checking: bool,
}

impl CircuitBreaker {
    /// Create a Closed breaker that opens after `failure_threshold` consecutive
    /// failures and stays open for `open_timeout`.
    pub fn new(failure_threshold: u32, open_timeout: Duration) -> Self {
        Self {
            state: CircuitState::Closed,
            failure_count: 0,
            failure_threshold: failure_threshold.max(1),
            half_open_success: 0,
            half_open_threshold: 3,
            open_timeout,
            opened_at: None,
            probing: false,
            checking: false,
        }
    }

    /// Record the result of a request. One that was admitted before the circuit
    /// opened says nothing about the time since, so it no longer counts.
    pub fn record(&mut self, admission: Admission, success: bool) {
        self.release(admission);
        match (self.state, admission, success) {
            (CircuitState::Closed, _, true) => self.failure_count = 0,
            (CircuitState::Closed, _, false) => {
                self.failure_count += 1;
                if self.failure_count >= self.failure_threshold {
                    self.open();
                }
            }
            (CircuitState::HalfOpen, Admission::Probe, true) => {
                self.half_open_success += 1;
                if self.half_open_success >= self.half_open_threshold {
                    self.state = CircuitState::Closed;
                    self.failure_count = 0;
                }
            }
            // A probe failed: back to Open for another timeout.
            (CircuitState::HalfOpen, Admission::Probe, false) => self.open(),
            (CircuitState::HalfOpen, Admission::Normal, _) | (CircuitState::Open, _, _) => {}
        }
    }

    /// The request ended without a result, so that the next one can be the probe.
    pub fn release(&mut self, admission: Admission) {
        if admission == Admission::Probe {
            self.probing = false;
        }
    }

    /// A request ended without a result. Whether the caller is to find out if the endpoint
    /// can be reached: one does that at a time, and ends it with
    /// [`end_check`](Self::end_check). A probe is on its way until then.
    pub fn start_check(&mut self, admission: Admission) -> bool {
        if self.checking {
            self.release(admission);
            return false;
        }
        self.checking = true;
        true
    }

    /// The result of the check for a request that was admitted so. To be reached is no
    /// answer, so it does not count as a success.
    pub fn end_check(&mut self, admission: Admission, reached: bool) {
        self.checking = false;
        match reached {
            true => self.release(admission),
            false => self.record(admission, false),
        }
    }

    fn open(&mut self) {
        self.state = CircuitState::Open;
        self.opened_at = Some(Instant::now());
    }

    /// Admit a request, or `None` when it must not be sent. In Open, this
    /// transitions to HalfOpen once `open_timeout` has elapsed. An admitted request
    /// ends with [`record`](Self::record) or [`release`](Self::release).
    pub fn admit(&mut self) -> Option<Admission> {
        self.admit_at(Instant::now())
    }

    /// [`admit`](Self::admit) as of `now`. The clock is a parameter so a test can
    /// step past the open timeout exactly instead of racing a wall-clock window
    /// (#1392).
    pub(crate) fn admit_at(&mut self, now: Instant) -> Option<Admission> {
        if self.state == CircuitState::Closed {
            return Some(Admission::Normal);
        }
        if self.state == CircuitState::Open {
            if now.saturating_duration_since(self.opened_at?) < self.open_timeout {
                return None;
            }
            self.state = CircuitState::HalfOpen;
            self.half_open_success = 0;
        }
        if self.probing {
            return None;
        }
        self.probing = true;
        Some(Admission::Probe)
    }
}

#[cfg(test)]
impl CircuitBreaker {
    /// End the current open window now, as if `open_timeout` had elapsed: the
    /// next [`admit`](Self::admit) admits the half-open probe.
    /// For tests that drive the breaker through the proxy, where the clock
    /// cannot be passed in; it touches only this breaker (#1392).
    pub(crate) fn expire_open_window(&mut self) {
        self.open_timeout = Duration::ZERO;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Admission::{Normal, Probe};

    const TIMEOUT: Duration = Duration::from_secs(30);

    /// A breaker that has just opened, and the time.
    fn opened() -> (CircuitBreaker, Instant) {
        let mut cb = CircuitBreaker::new(1, TIMEOUT);
        cb.record(Normal, false);
        assert_eq!(cb.state, CircuitState::Open);
        let at = cb.opened_at.expect("an open circuit has an open time");
        (cb, at)
    }

    #[test]
    fn opens_after_threshold_failures() {
        let mut cb = CircuitBreaker::new(3, TIMEOUT);
        assert_eq!(cb.admit(), Some(Normal));
        cb.record(Normal, false);
        cb.record(Normal, false);
        assert_eq!(cb.state, CircuitState::Closed, "not yet at threshold");
        cb.record(Normal, false);
        assert_eq!(cb.state, CircuitState::Open);

        let opened = cb.opened_at.expect("open time");
        assert_eq!(
            cb.admit_at(opened + TIMEOUT - Duration::from_millis(1)),
            None,
            "still Open one millisecond before the timeout"
        );
        assert_eq!(cb.state, CircuitState::Open);
        assert_eq!(cb.admit_at(opened + TIMEOUT), Some(Probe));
        assert_eq!(cb.state, CircuitState::HalfOpen);
    }

    /// #3076: one probe at a time, and three good ones in a row close the circuit.
    #[test]
    fn half_open_admits_one_probe_at_a_time() {
        let (mut cb, opened) = opened();
        for probe in 1..=3 {
            assert_eq!(cb.admit_at(opened + TIMEOUT), Some(Probe), "probe {probe}");
            for _ in 0..10 {
                assert_eq!(cb.admit_at(opened + TIMEOUT), None, "probe {probe} is out");
            }
            assert_eq!(cb.state, CircuitState::HalfOpen);
            cb.record(Probe, true);
        }
        assert_eq!(cb.state, CircuitState::Closed);
        assert_eq!(cb.admit(), Some(Normal));
    }

    /// A probe that ends without a result does not hold the place for ever.
    #[test]
    fn a_released_probe_makes_room_for_the_next() {
        let (mut cb, opened) = opened();
        assert_eq!(cb.admit_at(opened + TIMEOUT), Some(Probe));
        // Not by a request that was no probe.
        cb.release(Normal);
        assert_eq!(cb.admit_at(opened + TIMEOUT), None);
        cb.release(Probe);
        assert_eq!(cb.admit_at(opened + TIMEOUT), Some(Probe));
    }

    /// #4135: a request without a result counts when its endpoint cannot be reached. Being
    /// reached is no good answer.
    #[test]
    fn a_check_counts_only_as_a_failure_4135() {
        let mut cb = CircuitBreaker::new(2, TIMEOUT);
        for reached in [false, true] {
            assert!(cb.start_check(Normal));
            assert!(!cb.start_check(Normal), "one at a time");
            cb.end_check(Normal, reached);
            assert_eq!((cb.state, cb.failure_count), (CircuitState::Closed, 1));
        }
        assert!(cb.start_check(Normal));
        cb.end_check(Normal, false);
        assert_eq!(cb.state, CircuitState::Open);

        let at = |cb: &CircuitBreaker| cb.opened_at.expect("open time") + TIMEOUT;
        let now = at(&cb);
        assert_eq!(cb.admit_at(now), Some(Probe));
        assert!(cb.start_check(Probe));
        assert_eq!(cb.admit_at(now), None, "the probe is still out");
        cb.end_check(Probe, true);
        assert_eq!(
            (cb.state, cb.half_open_success),
            (CircuitState::HalfOpen, 0)
        );
        // A check from before has not ended: the probe makes room at once.
        assert_eq!(cb.admit_at(now), Some(Probe));
        assert!(cb.start_check(Normal));
        assert!(!cb.start_check(Probe));
        assert_eq!(cb.admit_at(now), Some(Probe));
        cb.end_check(Normal, true);
        assert!(cb.start_check(Probe));
        cb.end_check(Probe, false);
        assert_eq!(cb.state, CircuitState::Open);
    }

    #[test]
    fn half_open_probe_failure_reopens() {
        let (mut cb, opened) = opened();
        assert_eq!(cb.admit_at(opened + TIMEOUT), Some(Probe));
        cb.record(Probe, false);
        assert_eq!(cb.state, CircuitState::Open, "a failed probe reopens");
        let reopened = cb.opened_at.expect("reopen time");
        assert!(reopened >= opened);
        assert_eq!(
            cb.admit_at(reopened + TIMEOUT - Duration::from_secs(1)),
            None,
            "a whole new timeout before the next probe"
        );
        assert_eq!(cb.admit_at(reopened + TIMEOUT), Some(Probe));
    }

    /// The late result of a request from before the circuit opened neither closes
    /// it nor starts its timeout again.
    #[test]
    fn a_late_result_does_not_count() {
        let (mut cb, opened) = opened();
        cb.record(Normal, false);
        cb.record(Normal, true);
        assert_eq!((cb.state, cb.opened_at), (CircuitState::Open, Some(opened)));
        assert_eq!(cb.admit_at(opened + TIMEOUT), Some(Probe));
        for _ in 0..5 {
            cb.record(Normal, true);
            cb.record(Normal, false);
        }
        assert_eq!(cb.state, CircuitState::HalfOpen);
        assert_eq!(
            cb.admit_at(opened + TIMEOUT),
            None,
            "the probe is still out"
        );
    }

    /// `expire_open_window` ends the current window: the next request is the
    /// probe, without waiting on the clock.
    #[test]
    fn expire_open_window_admits_the_probe() {
        let (mut cb, _) = opened();
        assert_eq!(cb.admit(), None);
        cb.expire_open_window();
        assert_eq!(cb.admit(), Some(Probe));
    }

    #[test]
    fn success_in_closed_resets_failure_count() {
        let mut cb = CircuitBreaker::new(3, TIMEOUT);
        for success in [false, false, true, false, false] {
            cb.record(Normal, success);
        }
        assert_eq!(cb.state, CircuitState::Closed);
    }
}
