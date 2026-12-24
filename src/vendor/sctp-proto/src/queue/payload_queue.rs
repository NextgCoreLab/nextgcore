use crate::chunk::chunk_payload_data::ChunkPayloadData;
use crate::queue::reassembly_queue::Held;
use crate::util::*;

use std::collections::HashMap;

/// The chunks in flight.
#[derive(Default, Debug)]
pub(crate) struct PayloadQueue {
    // length: usize,
    chunk_map: HashMap<u32, ChunkPayloadData>,
    pub(crate) sorted: Vec<u32>,
    /// User data that is not acknowledged.
    n_bytes: usize,
    /// All that is kept, also what a gap block has acknowledged.
    kept: Held,
}

impl PayloadQueue {
    pub(crate) fn new() -> Self {
        PayloadQueue::default()
    }

    pub(crate) fn update_sorted_keys(&mut self) {
        if let Some(&first) = self.sorted.first() {
            self.sorted.sort_by_key(|tsn| sna32key(first, *tsn));
        }
    }

    pub(crate) fn push_no_check(&mut self, p: ChunkPayloadData) {
        self.n_bytes += p.user_data.len();
        self.kept.bytes += p.user_data.len();
        self.kept.chunks += 1;
        self.sorted.push(p.tsn);
        self.chunk_map.insert(p.tsn, p);
        //self.length += 1;
        self.update_sorted_keys();
    }

    /// pop pops only if the oldest chunk's TSN matches the given TSN.
    pub(crate) fn pop(&mut self, tsn: u32) -> Option<ChunkPayloadData> {
        if !self.sorted.is_empty() && tsn == self.sorted[0] {
            self.sorted.remove(0);
            if let Some(c) = self.chunk_map.remove(&tsn) {
                //self.length -= 1;
                self.kept.bytes -= c.user_data.len();
                self.kept.chunks -= 1;
                if !c.acked {
                    self.n_bytes -= c.user_data.len();
                }
                return Some(c);
            }
        }

        None
    }

    /// get returns reference to chunkPayloadData with the given TSN value.
    pub(crate) fn get(&self, tsn: u32) -> Option<&ChunkPayloadData> {
        self.chunk_map.get(&tsn)
    }
    pub(crate) fn get_mut(&mut self, tsn: u32) -> Option<&mut ChunkPayloadData> {
        self.chunk_map.get_mut(&tsn)
    }

    /// nextgcore patch: the data stays until the cumulative TSN covers it. The peer may take a
    /// chunk back that it reported in a gap block (RFC 9260 section 6.2).
    pub(crate) fn mark_as_acked(&mut self, tsn: u32) -> usize {
        if let Some(c) = self.chunk_map.get_mut(&tsn) {
            c.acked = true;
            c.was_acked = true;
            c.retransmit = false;
            let n = c.user_data.len();
            self.n_bytes -= n;
            n
        } else {
            0
        }
    }

    /// The chunks the peer reported once and does not any more are in flight again (RFC 9260
    /// section 6.2.1 D iv), and are repeated like any other. nextgcore patch.
    pub(crate) fn take_back(&mut self, still_reported: impl Fn(u32) -> bool) {
        for c in self.chunk_map.values_mut() {
            if c.acked && !still_reported(c.tsn) {
                c.acked = false;
                self.n_bytes += c.user_data.len();
            }
        }
    }

    pub(crate) fn kept(&self) -> Held {
        self.kept
    }

    pub(crate) fn mark_all_to_retrasmit(&mut self) {
        for c in self.chunk_map.values_mut() {
            if c.acked || c.abandoned() {
                continue;
            }
            c.retransmit = true;
        }
    }

    pub(crate) fn get_num_bytes(&self) -> usize {
        self.n_bytes
    }

    pub(crate) fn len(&self) -> usize {
        //assert_eq!(self.chunk_map.len(), self.length);
        self.chunk_map.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
