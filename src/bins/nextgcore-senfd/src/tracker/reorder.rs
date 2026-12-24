//! The 200 ms reorder buffer in front of the tracker (nextgsim#469 plan §7
//! item 8; `docs/sen2-v0.md` §4.4 and §7).
//!
//! Reports from several SenEs reach senfd in arrival order, which the network
//! decides. The buffer holds each accepted report until senfd's clock is
//! [`REORDER_WINDOW_MS`] past its measurement time `tMs`, then releases the
//! held reports in one canonical order: `(tMs, seneId, seq)`. Two runs that
//! receive the same reports, each within its window, therefore feed the
//! tracker the same sequence and get bit-identical tracks, whatever the
//! arrival order.
//!
//! A report whose slot was already released (its `tMs` is at or before the
//! release horizon) is **late**: dropped and counted, never fed out of order.
//! The HTTP answer is still `200`; the count becomes
//! `senf_sen2_late_dropped_total` in the caller.

use super::Report;

/// How long a report waits for earlier ones, in milliseconds.
pub const REORDER_WINDOW_MS: u64 = 200;

/// The most reports the buffer holds. At the sen2/v0 limits (20 reports/s per
/// SenE, 32 sessions) a 200 ms window holds at most 128; the margin covers a
/// SenE whose clock runs ahead within the 5 s skew senfd accepts. A report
/// beyond it is dropped and counted.
pub const MAX_BUFFERED: usize = 1024;

/// What became of a pushed report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Push {
    /// Held until its slot is released.
    Buffered,
    /// Its slot was already released: dropped, counted in `late_dropped`.
    Late,
    /// The buffer was full: dropped, counted in `overflow_dropped`.
    Overflow,
}

/// The buffer's counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReorderStats {
    pub late_dropped: u64,
    pub overflow_dropped: u64,
    pub released: u64,
}

#[derive(Debug, Default)]
pub struct ReorderBuffer {
    held: Vec<Report>,
    /// Every report with `t_ms` at or before this has been released (or would
    /// have been): `None` before the first release.
    horizon: Option<u64>,
    stats: ReorderStats,
}

impl ReorderBuffer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Takes an accepted report that arrived at `arrival_ms` (senfd's clock,
    /// Unix-epoch ms, the clock [`ReorderBuffer::release`] is called with).
    ///
    /// The report is late when it is already [`REORDER_WINDOW_MS`] old on
    /// arrival, or when its slot was released. Lateness so depends on the
    /// report's own age, not on how often the caller releases.
    pub fn push(&mut self, report: Report, arrival_ms: u64) -> Push {
        let too_old = report.t_ms.saturating_add(REORDER_WINDOW_MS) <= arrival_ms;
        if too_old || self.horizon.is_some_and(|h| report.t_ms <= h) {
            self.stats.late_dropped += 1;
            return Push::Late;
        }
        if self.held.len() >= MAX_BUFFERED {
            self.stats.overflow_dropped += 1;
            return Push::Overflow;
        }
        self.held.push(report);
        Push::Buffered
    }

    /// Releases, in `(tMs, seneId, seq)` order, every held report whose `tMs`
    /// is at or before `now_ms − 200`. The horizon never moves back, so a
    /// clock step backwards releases nothing new and makes nothing late twice.
    pub fn release(&mut self, now_ms: u64) -> Vec<Report> {
        let cut = now_ms.saturating_sub(REORDER_WINDOW_MS);
        let horizon = self.horizon.map_or(cut, |h| h.max(cut));
        self.horizon = Some(horizon);
        let (mut out, keep): (Vec<Report>, Vec<Report>) = std::mem::take(&mut self.held)
            .into_iter()
            .partition(|r| r.t_ms <= horizon);
        self.held = keep;
        out.sort_by(|a, b| {
            a.t_ms
                .cmp(&b.t_ms)
                .then_with(|| a.sene.id.cmp(&b.sene.id))
                .then_with(|| a.seq.cmp(&b.seq))
        });
        self.stats.released += out.len() as u64;
        out
    }

    /// Every report measured up to here has been released: a later one is late.
    /// `None` before the first release.
    pub fn horizon(&self) -> Option<u64> {
        self.horizon
    }

    pub fn stats(&self) -> ReorderStats {
        self.stats
    }

    /// How many reports are held.
    pub fn len(&self) -> usize {
        self.held.len()
    }

    pub fn is_empty(&self) -> bool {
        self.held.is_empty()
    }
}
