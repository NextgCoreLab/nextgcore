//! SBI Message Priority (TS 29.500 §6.8, `3gpp-Sbi-Message-Priority`): the priority
//! of the request being served is given to the requests it causes, and the traffic
//! reduction a producer asks for falls on the low priorities first (#2923).

use std::future::Future;
use std::time::{Duration, Instant};

use crate::constants::custom_header::MESSAGE_PRIORITY;
use crate::message::SbiHttpMessage;
use crate::trace_context::Trace;

/// The priority of a request without the header (TS 29.500 §6.8.4).
pub const DEFAULT_PRIORITY: u8 = 24;
/// The priority of the requests with which an NF ends its registrations when it stops
/// (#3415): above the default, so that a `Retry-After` of the producer does not hold them
/// back. The NF does not wait and cannot repeat them.
pub const SHUTDOWN_PRIORITY: u8 = 16;
/// The lowest priority; 0 is the highest (TS 29.500 §6.8.4).
pub const LOWEST_PRIORITY: u8 = 31;

tokio::task_local! {
    static SERVED: Option<u8>;
}

/// The priority `message` states, `None` when it has no valid one (0 to 31).
pub fn stated_priority(message: &SbiHttpMessage) -> Option<u8> {
    message
        .get_header(MESSAGE_PRIORITY)?
        .trim()
        .parse::<u8>()
        .ok()
        .filter(|p| *p <= LOWEST_PRIORITY)
}

/// Run `f` for work of the given priority: every SBI request `f` sends carries it,
/// unless the request has a priority of its own. The SBI server does this for each
/// request it serves. An NF does it for a procedure it starts itself. A task spawned
/// inside `f` does not inherit it.
///
/// The requests of `f` also have one trace ID (#2932): that of the work in which this
/// function is called, else a new one. So a task spawned with
/// `with_priority(served_priority(), ..)` goes on with the trace of its parent.
///
/// `f` is boxed at once: a whole procedure is large, and is not to be on the stack of each
/// caller (#3451).
pub fn with_priority<F: Future>(priority: Option<u8>, f: F) -> impl Future<Output = F::Output> {
    // Read here and not in the future: that one can run in another task.
    in_trace(Trace::current_or_new(), priority, f)
}

/// Run `f` for work of the given priority in `trace`. The SBI server does this with the
/// trace of each request it serves.
pub(crate) fn in_trace<F: Future>(
    trace: Trace,
    priority: Option<u8>,
    f: F,
) -> impl Future<Output = F::Output> {
    let priority = priority.filter(|p| *p <= LOWEST_PRIORITY);
    trace.scope(SERVED.scope(priority, Box::pin(f)))
}

/// The priority of the work this task does, if one was stated.
pub fn served_priority() -> Option<u8> {
    SERVED.try_with(|p| *p).ok().flatten()
}

/// How long a request counts for the traffic mix.
pub(crate) const WINDOW: Duration = Duration::from_secs(10);
const SLOTS: usize = 5;
/// Fewer requests than this in the window say nothing about the mix.
pub(crate) const MIN_SAMPLE: u32 = 10;

#[derive(Debug, Clone, Copy, Default)]
struct Slot {
    /// Which stretch of time this slot counts.
    number: u64,
    wanted: [u32; LOWEST_PRIORITY as usize + 1],
    accepted: u32,
}

/// The requests of the last [`WINDOW`] by priority, and how many were accepted.
#[derive(Debug, Clone)]
pub(crate) struct Traffic {
    since: Instant,
    slots: [Slot; SLOTS],
}

impl Traffic {
    pub(crate) fn new(now: Instant) -> Self {
        Self {
            since: now,
            slots: [Slot::default(); SLOTS],
        }
    }

    fn number(&self, now: Instant) -> u64 {
        let slot = WINDOW.as_millis() / SLOTS as u128;
        // From SLOTS on, so an unused slot (number 0) is never in the window.
        (now.saturating_duration_since(self.since).as_millis() / slot) as u64 + SLOTS as u64
    }

    fn slot(&mut self, now: Instant) -> &mut Slot {
        let number = self.number(now);
        let slot = &mut self.slots[number as usize % SLOTS];
        if slot.number != number {
            *slot = Slot {
                number,
                ..Slot::default()
            };
        }
        slot
    }

    /// Count a request this NF wanted to send.
    pub(crate) fn wanted(&mut self, priority: u8, now: Instant) {
        self.slot(now).wanted[priority.min(LOWEST_PRIORITY) as usize] += 1;
    }

    /// Count a request the producer accepted.
    pub(crate) fn accepted(&mut self, now: Instant) {
        self.slot(now).accepted += 1;
    }

    fn live(&self, now: Instant) -> impl Iterator<Item = &Slot> {
        let number = self.number(now);
        self.slots
            .iter()
            .filter(move |s| s.number + SLOTS as u64 > number)
    }

    /// `(wanted, accepted)` in the window.
    pub(crate) fn totals(&self, now: Instant) -> (u32, u32) {
        self.live(now).fold((0, 0), |(w, a), s| {
            (w + s.wanted.iter().sum::<u32>(), a + s.accepted)
        })
    }

    /// The chance with which a request of `priority` is held back so that the whole
    /// traffic falls by `reduction` (0.0 to 1.0): lower priorities go first, and a
    /// higher one is touched only when all of those do not add up to the reduction
    /// (TS 29.500 §6.4.2.1). While the mix is not known yet, a request above the
    /// default priority is sent.
    pub(crate) fn hold_back(&self, priority: u8, reduction: f64, now: Instant) -> f64 {
        if reduction <= 0.0 {
            return 0.0;
        }
        if reduction >= 1.0 {
            return 1.0;
        }
        let priority = priority.min(LOWEST_PRIORITY) as usize;
        let mut wanted = [0u32; LOWEST_PRIORITY as usize + 1];
        for slot in self.live(now) {
            for (sum, n) in wanted.iter_mut().zip(slot.wanted) {
                *sum += n;
            }
        }
        // An ordinary request is part of the traffic it is judged by. A priority one is
        // judged by the traffic before it, so it does not itself tip the balance.
        let important = priority < DEFAULT_PRIORITY as usize;
        if !important {
            wanted[priority] += 1;
        }
        let total: u32 = wanted.iter().sum();
        if important && total < MIN_SAMPLE {
            return 0.0;
        }
        let lower: u32 = wanted[priority + 1..].iter().sum();
        let missing = reduction * f64::from(total) - f64::from(lower);
        (missing / f64::from(wanted[priority].max(1))).clamp(0.0, 1.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stated_priority_is_0_to_31() {
        let stated = |v: &str| {
            let mut m = SbiHttpMessage::new();
            m.set_header("3gpp-sbi-message-priority", v);
            stated_priority(&m)
        };
        assert_eq!(stated("0"), Some(0));
        assert_eq!(stated(" 31 "), Some(31));
        for bad in ["32", "-1", "", "high", "256", "1.5"] {
            assert_eq!(stated(bad), None, "{bad:?}");
        }
        assert_eq!(stated_priority(&SbiHttpMessage::new()), None);
    }

    #[tokio::test]
    async fn the_priority_is_known_only_inside_its_work() {
        assert_eq!(served_priority(), None);
        with_priority(Some(3), async {
            assert_eq!(served_priority(), Some(3));
            with_priority(None, async { assert_eq!(served_priority(), None) }).await;
        })
        .await;
        with_priority(Some(40), async { assert_eq!(served_priority(), None) }).await;
        assert_eq!(served_priority(), None);
    }

    /// #3451: the work is not on the stack of its caller, however large it is.
    #[tokio::test]
    async fn the_work_is_not_in_the_future_3451() {
        let work = async {
            let large = [1u8; 100_000];
            tokio::task::yield_now().await;
            large.len()
        };
        let with = with_priority(Some(3), work);
        assert!(std::mem::size_of_val(&with) < 1_000);
        assert_eq!(with.await, 100_000);
    }

    /// 100 requests, `high` of them of priority 8.
    fn mix(high: u32, now: Instant) -> Traffic {
        let mut t = Traffic::new(now);
        for i in 0..100 {
            t.wanted(if i < high { 8 } else { DEFAULT_PRIORITY }, now);
        }
        t
    }

    #[test]
    fn the_low_priorities_carry_the_reduction_first() {
        let now = Instant::now();
        let t = mix(20, now);
        assert_eq!(t.hold_back(8, 0.5, now), 0.0);
        // 50 of 80 ordinary ones.
        let ordinary = t.hold_back(DEFAULT_PRIORITY, 0.5, now);
        assert!((0.60..0.65).contains(&ordinary), "{ordinary}");
        // 90 % is more than all ordinary ones: half of the priority requests too.
        assert_eq!(t.hold_back(DEFAULT_PRIORITY, 0.9, now), 1.0);
        let priority = t.hold_back(8, 0.9, now);
        assert!((0.4..0.6).contains(&priority), "{priority}");
        for p in [0, 8, DEFAULT_PRIORITY, LOWEST_PRIORITY] {
            assert_eq!(t.hold_back(p, 1.0, now), 1.0);
            assert_eq!(t.hold_back(p, 0.0, now), 0.0);
        }
    }

    #[test]
    fn traffic_of_one_priority_is_reduced_as_asked() {
        let now = Instant::now();
        let ordinary = mix(0, now).hold_back(DEFAULT_PRIORITY, 0.3, now);
        assert!((0.29..0.32).contains(&ordinary), "{ordinary}");
        let priority = mix(100, now).hold_back(8, 0.3, now);
        assert!((0.29..0.32).contains(&priority), "{priority}");
    }

    #[test]
    fn a_priority_request_is_sent_while_the_mix_is_unknown() {
        let now = Instant::now();
        let t = Traffic::new(now);
        assert_eq!(t.hold_back(8, 0.5, now), 0.0);
        assert_eq!(t.hold_back(DEFAULT_PRIORITY, 0.5, now), 0.5);
    }

    #[test]
    fn requests_leave_the_window() {
        let start = Instant::now();
        let mut t = mix(0, start);
        t.accepted(start);
        assert_eq!(t.totals(start), (100, 1));
        let later = start + WINDOW / 2;
        t.wanted(DEFAULT_PRIORITY, later);
        assert_eq!(t.totals(later), (101, 1));
        assert_eq!(t.totals(start + WINDOW), (1, 0));
        assert_eq!(t.totals(start + WINDOW * 3), (0, 0));
    }
}
