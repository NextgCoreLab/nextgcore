//! nextgcore patch: which TSNs beyond the cumulative one were received, a bit
//! for each.
use crate::chunk::chunk_selective_ack::GapAckBlock;

/// How far a TSN can be from the cumulative TSN: a gap block has 16 bits for it (RFC 9260
/// section 3.3.4).
pub(crate) const FARTHEST: u32 = u16::MAX as u32;

/// One bit for each TSN up to [`FARTHEST`] after the cumulative one, at the place its lower
/// 16 bits name: 8 KiB, taken with the first gap. Each method is given the cumulative TSN,
/// which only moves on through [`Self::take_next`] and [`Self::forget_through`].
#[derive(Debug, Default)]
pub(crate) struct ReceivedTsns {
    bits: Vec<u64>,
    count: usize,
    /// Holds only while `count` is not 0.
    highest: u32,
}

fn place(tsn: u32) -> (usize, u32) {
    (usize::from(tsn as u16) / 64, tsn % 64)
}

impl ReceivedTsns {
    pub(crate) fn len(&self) -> usize {
        self.count
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.count == 0
    }

    fn has(&self, tsn: u32) -> bool {
        let (word, bit) = place(tsn);
        self.count > 0 && self.bits[word] >> bit & 1 == 1
    }

    /// Whether `tsn` was not received yet and can be reported.
    pub(crate) fn is_new(&self, tsn: u32, cumulative: u32) -> bool {
        (1..=FARTHEST).contains(&tsn.wrapping_sub(cumulative)) && !self.has(tsn)
    }

    pub(crate) fn insert(&mut self, tsn: u32, cumulative: u32) -> bool {
        if !self.is_new(tsn, cumulative) {
            return false;
        }
        if self.bits.is_empty() {
            self.bits = vec![0; 1 << 10];
        }
        let (word, bit) = place(tsn);
        self.bits[word] |= 1 << bit;
        if self.count == 0 || tsn.wrapping_sub(cumulative) > self.highest.wrapping_sub(cumulative) {
            self.highest = tsn;
        }
        self.count += 1;
        true
    }

    pub(crate) fn highest(&self) -> Option<u32> {
        (self.count > 0).then_some(self.highest)
    }

    fn clear(&mut self, tsn: u32) {
        let (word, bit) = place(tsn);
        self.bits[word] &= !(1 << bit);
        self.count -= 1;
    }

    /// Takes the TSN after the cumulative one out, if it was received.
    pub(crate) fn take_next(&mut self, cumulative: u32) -> bool {
        let next = cumulative.wrapping_add(1);
        let has = self.has(next);
        if has {
            self.clear(next);
        }
        has
    }

    /// Takes the TSNs up to `tsn` out: it is the new cumulative TSN.
    pub(crate) fn forget_through(&mut self, tsn: u32, cumulative: u32) {
        let through = tsn.wrapping_sub(cumulative);
        while let Some(at) = self.next(true, 1, cumulative).filter(|at| *at <= through) {
            self.clear(cumulative.wrapping_add(at));
        }
    }

    /// Takes one TSN out that is not to be reported any more.
    pub(crate) fn take_back(&mut self, tsn: u32, cumulative: u32) {
        if !self.has(tsn) {
            return;
        }
        self.clear(tsn);
        if tsn == self.highest && self.count > 0 {
            let mut below = tsn.wrapping_sub(1);
            while !self.has(below) {
                let (word, bit) = place(below);
                let whole = bit == 63 && self.bits[word] == 0;
                below = below.wrapping_sub(if whole { 64 } else { 1 });
            }
            debug_assert!(below.wrapping_sub(cumulative) <= FARTHEST);
            self.highest = below;
        }
    }

    /// The first TSN from `from` after the cumulative one up to the highest that was received,
    /// or was not, counted from the cumulative one.
    fn next(&self, received: bool, from: u32, cumulative: u32) -> Option<u32> {
        let last = self.highest()?.wrapping_sub(cumulative);
        let mut at = from;
        while at <= last {
            let (word, bit) = place(cumulative.wrapping_add(at));
            let word = self.bits[word];
            let rest = if received { word } else { !word } >> bit;
            if rest != 0 {
                return Some(at + rest.trailing_zeros()).filter(|at| *at <= last);
            }
            at += 64 - bit;
        }
        None
    }

    /// The first `most` gap blocks of a SACK.
    pub(crate) fn gap_ack_blocks(&self, cumulative: u32, most: usize) -> Vec<GapAckBlock> {
        let mut blocks = vec![];
        let mut from = 1;
        while blocks.len() < most {
            let Some(start) = self.next(true, from, cumulative) else {
                break;
            };
            let end = match self.next(false, start, cumulative) {
                Some(missing) => missing - 1,
                None => self.highest.wrapping_sub(cumulative),
            };
            blocks.push(GapAckBlock {
                start: start as u16,
                end: end as u16,
            });
            from = end + 1;
        }
        blocks
    }
}
