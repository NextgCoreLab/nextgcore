use crate::chunk::chunk_payload_data::{ChunkPayloadData, PayloadProtocolIdentifier};
use crate::error::{Error, Result};
use crate::util::*;
use crate::StreamId;

use bytes::{Bytes, BytesMut};

fn sort_chunks_by_tsn(c: &mut [ChunkPayloadData]) {
    if let Some(first) = c.first().map(|c| c.tsn) {
        c.sort_by_key(|c| sna32key(first, c.tsn));
    }
}

fn sort_chunks_by_ssn(c: &mut [Chunks]) {
    if let Some(first) = c.first().map(|c| c.ssn) {
        c.sort_by_key(|c| sna16key(first, c.ssn));
    }
}

/// What a stored chunk takes besides its user data, at most. Measured by
/// `a_stored_chunk_costs_no_more_than_counted`. nextgcore patch.
pub(crate) const CHUNK_COST: usize = 256;

/// What is stored of the received data. nextgcore patch.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Held {
    pub(crate) bytes: usize,
    pub(crate) chunks: usize,
}

impl Held {
    /// The memory it takes.
    pub(crate) fn cost(self) -> usize {
        self.bytes + self.chunks * CHUNK_COST
    }
}

/// Gives back what a vector needed when it was longer. nextgcore patch.
fn trim<T>(v: &mut Vec<T>) {
    if v.capacity() > 2 * v.len() + 4 || v.is_empty() {
        v.shrink_to_fit();
    }
}

/// Appends with room for twice the elements at most, from the first one on: `Vec::push`
/// starts with room for four. nextgcore patch.
fn append<T>(v: &mut Vec<T>, element: T) {
    if v.len() == v.capacity() {
        v.reserve_exact(v.len().max(1));
    }
    v.push(element);
}

/// A chunk of data from the stream
#[derive(Debug, PartialEq)]
pub struct Chunk {
    /// The contents of the chunk
    pub bytes: Bytes,
}

/// Chunks is a set of chunks that share the same SSN
#[derive(Default, Debug, Clone)]
pub struct Chunks {
    /// used only with the ordered chunks
    pub(crate) ssn: u16,
    pub ppi: PayloadProtocolIdentifier,
    pub chunks: Vec<ChunkPayloadData>,
    offset: usize,
    index: usize,
}

impl Chunks {
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn len(&self) -> usize {
        let mut l = 0;
        for c in &self.chunks {
            l += c.user_data.len();
        }
        l
    }

    // Concat all fragments into the buffer
    pub fn read(&self, buf: &mut [u8]) -> Result<usize> {
        let mut n_written = 0;
        for c in &self.chunks {
            let to_copy = c.user_data.len();
            let n = std::cmp::min(to_copy, buf.len() - n_written);
            buf[n_written..n_written + n].copy_from_slice(&c.user_data[..n]);
            n_written += n;
            if n < to_copy {
                return Err(Error::ErrShortBuffer);
            }
        }
        Ok(n_written)
    }

    pub fn next(&mut self, max_length: usize) -> Option<Chunk> {
        if self.index >= self.chunks.len() {
            return None;
        }

        let mut buf = BytesMut::with_capacity(max_length);

        let mut n_written = 0;
        while self.index < self.chunks.len() {
            let to_copy = self.chunks[self.index].user_data[self.offset..].len();
            let n = std::cmp::min(to_copy, max_length - n_written);
            buf.extend_from_slice(&self.chunks[self.index].user_data[self.offset..self.offset + n]);
            n_written += n;
            if n < to_copy {
                self.offset += n;
                return Some(Chunk {
                    bytes: buf.freeze(),
                });
            }
            self.index += 1;
            self.offset = 0;
        }

        Some(Chunk {
            bytes: buf.freeze(),
        })
    }

    pub(crate) fn new(
        ssn: u16,
        ppi: PayloadProtocolIdentifier,
        chunks: Vec<ChunkPayloadData>,
    ) -> Self {
        Chunks {
            ssn,
            ppi,
            chunks,
            offset: 0,
            index: 0,
        }
    }

    pub(crate) fn push(&mut self, chunk: ChunkPayloadData) -> bool {
        // check if dup
        for c in &self.chunks {
            if c.tsn == chunk.tsn {
                return false;
            }
        }

        // append and sort
        append(&mut self.chunks, chunk);
        sort_chunks_by_tsn(&mut self.chunks);

        // Check if we now have a complete set
        self.is_complete()
    }

    pub(crate) fn is_complete(&self) -> bool {
        // Condition for complete set
        //   0. Has at least one chunk.
        //   1. Begins with beginningFragment set to true
        //   2. Ends with endingFragment set to true
        //   3. TSN monotinically increase by 1 from beginning to end

        // 0.
        let n_chunks = self.chunks.len();
        if n_chunks == 0 {
            return false;
        }

        // 1.
        if !self.chunks[0].beginning_fragment {
            return false;
        }

        // 2.
        if !self.chunks[n_chunks - 1].ending_fragment {
            return false;
        }

        // 3.
        let mut last_tsn = 0u32;
        for (i, c) in self.chunks.iter().enumerate() {
            if i > 0 {
                // Fragments must have contiguous TSN
                // From RFC 4960 Section 3.3.1:
                //   When a user message is fragmented into multiple chunks, the TSNs are
                //   used by the receiver to reassemble the message.  This means that the
                //   TSNs for each fragment of a fragmented user message MUST be strictly
                //   sequential.
                if c.tsn != last_tsn.wrapping_add(1) {
                    // mid or end fragment is missing
                    return false;
                }
            }

            last_tsn = c.tsn;
        }

        true
    }
}

#[derive(Default, Debug)]
pub(crate) struct ReassemblyQueue {
    pub(crate) si: StreamId,
    pub(crate) next_ssn: u16,
    /// expected SSN for next ordered chunk
    pub(crate) ordered: Vec<Chunks>,
    pub(crate) unordered: Vec<Chunks>,
    pub(crate) unordered_chunks: Vec<ChunkPayloadData>,
    held: Held,
}

impl ReassemblyQueue {
    /// From RFC 4960 Sec 6.5:
    ///   The Stream Sequence Number in all the streams MUST start from 0 when
    ///   the association is Established.  Also, when the Stream Sequence
    ///   Number reaches the value 65535 the next Stream Sequence Number MUST
    ///   be set to 0.
    pub(crate) fn new(si: StreamId) -> Self {
        ReassemblyQueue {
            si,
            next_ssn: 0, // From RFC 4960 Sec 6.5:
            ordered: vec![],
            unordered: vec![],
            unordered_chunks: vec![],
            held: Held::default(),
        }
    }

    pub(crate) fn push(&mut self, chunk: ChunkPayloadData) -> bool {
        if chunk.stream_identifier != self.si {
            return false;
        }

        if chunk.unordered {
            // First, insert into unordered_chunks array
            self.add(&chunk);
            append(&mut self.unordered_chunks, chunk);
            sort_chunks_by_tsn(&mut self.unordered_chunks);

            // Scan unordered_chunks that are contiguous (in TSN)
            // If found, append the complete set to the unordered array
            if let Some(cset) = self.find_complete_unordered_chunk_set() {
                append(&mut self.unordered, cset);
                return true;
            }

            false
        } else {
            // This is an ordered chunk
            if sna16lt(chunk.stream_sequence_number, self.next_ssn) {
                return false;
            }

            // Check if a chunkSet with the SSN already exists
            let ssn = chunk.stream_sequence_number;
            if let Some(i) = self.ordered.iter().position(|s| s.ssn == ssn) {
                // nextgcore patch: one that is there already is not counted twice.
                if self.ordered[i].chunks.iter().any(|c| c.tsn == chunk.tsn) {
                    return false;
                }
                self.add(&chunk);
                return self.ordered[i].push(chunk);
            }

            self.add(&chunk);

            // If not found, create a new chunkSet
            let mut cset = Chunks::new(chunk.stream_sequence_number, chunk.payload_type, vec![]);
            let unordered = chunk.unordered;
            let ok = cset.push(chunk);
            append(&mut self.ordered, cset);
            if !unordered {
                sort_chunks_by_ssn(&mut self.ordered);
            }

            ok
        }
    }

    pub(crate) fn find_complete_unordered_chunk_set(&mut self) -> Option<Chunks> {
        let mut start_idx = -1isize;
        let mut n_chunks = 0usize;
        let mut last_tsn = 0u32;
        let mut found = false;

        for (i, c) in self.unordered_chunks.iter().enumerate() {
            // seek beginning
            if c.beginning_fragment {
                start_idx = i as isize;
                n_chunks = 1;
                last_tsn = c.tsn;

                if c.ending_fragment {
                    found = true;
                    break;
                }
                continue;
            }

            if start_idx < 0 {
                continue;
            }

            // Check if contiguous in TSN
            if c.tsn != last_tsn.wrapping_add(1) {
                start_idx = -1;
                continue;
            }

            last_tsn = c.tsn;
            n_chunks += 1;

            if c.ending_fragment {
                found = true;
                break;
            }
        }

        if !found {
            return None;
        }

        // Extract the range of chunks
        let chunks: Vec<ChunkPayloadData> = self
            .unordered_chunks
            .drain(start_idx as usize..(start_idx as usize) + n_chunks)
            .collect();
        trim(&mut self.unordered_chunks);
        Some(Chunks::new(0, chunks[0].payload_type, chunks))
    }

    pub(crate) fn is_readable(&self) -> bool {
        // Check unordered first
        if !self.unordered.is_empty() {
            // The chunk sets in r.unordered should all be complete.
            return true;
        }

        // Check ordered sets
        if !self.ordered.is_empty() {
            let cset = &self.ordered[0];
            if cset.is_complete() && sna16lte(cset.ssn, self.next_ssn) {
                return true;
            }
        }
        false
    }

    pub(crate) fn read(&mut self) -> Option<Chunks> {
        // Check unordered first
        let chunks = if !self.unordered.is_empty() {
            self.unordered.remove(0)
        } else if !self.ordered.is_empty() {
            // Now, check ordered
            let chunks = &self.ordered[0];
            if !chunks.is_complete() {
                return None;
            }
            if sna16gt(chunks.ssn, self.next_ssn) {
                return None;
            }
            if chunks.ssn == self.next_ssn {
                self.next_ssn = self.next_ssn.wrapping_add(1);
            }
            self.ordered.remove(0)
        } else {
            return None;
        };

        trim(&mut self.unordered);
        trim(&mut self.ordered);
        self.subtract(chunks.len(), chunks.chunks.len());

        Some(chunks)
    }

    /// Use last_ssn to locate a chunkSet then remove it if the set has
    /// not been complete
    pub(crate) fn forward_tsn_for_ordered(&mut self, last_ssn: u16) {
        let (bytes, chunks) = self
            .ordered
            .iter()
            .filter(|s| sna16lte(s.ssn, last_ssn) && !s.is_complete())
            .fold((0, 0), |(bytes, chunks), s| {
                (bytes + s.len(), chunks + s.chunks.len())
            });
        self.subtract(bytes, chunks);

        self.ordered
            .retain(|s| !sna16lte(s.ssn, last_ssn) || s.is_complete());
        trim(&mut self.ordered);

        // Finally, forward next_ssn
        if sna16lte(self.next_ssn, last_ssn) {
            self.next_ssn = last_ssn.wrapping_add(1);
        }
    }

    /// Remove all fragments in the unordered sets that contains chunks
    /// equal to or older than `new_cumulative_tsn`.
    /// We know all sets in the r.unordered are complete ones.
    /// Just remove chunks that are equal to or older than new_cumulative_tsn
    /// from the unordered_chunks
    pub(crate) fn forward_tsn_for_unordered(&mut self, new_cumulative_tsn: u32) {
        let mut last_idx: isize = -1;
        for (i, c) in self.unordered_chunks.iter().enumerate() {
            if sna32gt(c.tsn, new_cumulative_tsn) {
                break;
            }
            last_idx = i as isize;
        }
        if last_idx >= 0 {
            for i in 0..(last_idx + 1) as usize {
                self.subtract(self.unordered_chunks[i].user_data.len(), 1);
            }
            self.unordered_chunks.drain(..(last_idx + 1) as usize);
            trim(&mut self.unordered_chunks);
        }
    }

    /// The chunks that are stored, in no order. nextgcore patch.
    fn stored(&self) -> impl Iterator<Item = &ChunkPayloadData> {
        self.ordered
            .iter()
            .chain(&self.unordered)
            .flat_map(|s| &s.chunks)
            .chain(&self.unordered_chunks)
    }

    /// The highest TSN stored after `tsn`. nextgcore patch.
    pub(crate) fn highest_after(&self, tsn: u32) -> Option<u32> {
        self.stored()
            .map(|c| c.tsn)
            .filter(|t| sna32gt(*t, tsn))
            .max_by_key(|t| t.wrapping_sub(tsn))
    }

    /// Drops the chunk with this TSN. nextgcore patch.
    pub(crate) fn remove(&mut self, tsn: u32) -> bool {
        let at = |chunks: &[ChunkPayloadData]| chunks.iter().position(|c| c.tsn == tsn);
        let removed = if let Some(i) = at(&self.unordered_chunks) {
            self.unordered_chunks.remove(i)
        } else if let Some((s, i)) =
            (self.ordered.iter().enumerate()).find_map(|(s, set)| Some((s, at(&set.chunks)?)))
        {
            let removed = self.ordered[s].chunks.remove(i);
            trim(&mut self.ordered[s].chunks);
            if self.ordered[s].chunks.is_empty() {
                self.ordered.remove(s);
            }
            removed
        } else if let Some((s, i)) =
            (self.unordered.iter().enumerate()).find_map(|(s, set)| Some((s, at(&set.chunks)?)))
        {
            // The rest of the message waits for this fragment again.
            let mut rest = self.unordered.remove(s).chunks;
            let removed = rest.remove(i);
            for c in rest {
                append(&mut self.unordered_chunks, c);
            }
            sort_chunks_by_tsn(&mut self.unordered_chunks);
            removed
        } else {
            return false;
        };
        trim(&mut self.ordered);
        trim(&mut self.unordered);
        trim(&mut self.unordered_chunks);
        self.subtract(removed.user_data.len(), 1);
        true
    }

    fn add(&mut self, chunk: &ChunkPayloadData) {
        self.held.bytes += chunk.user_data.len();
        self.held.chunks += 1;
    }

    fn subtract(&mut self, bytes: usize, chunks: usize) {
        self.held.bytes -= bytes;
        self.held.chunks -= chunks;
    }

    pub(crate) fn held(&self) -> Held {
        self.held
    }

    /// [`Self::held`], counted again.
    #[cfg(test)]
    pub(crate) fn counted(&self) -> Held {
        Held {
            bytes: self.stored().map(|c| c.user_data.len()).sum(),
            chunks: self.stored().count(),
        }
    }

    #[cfg(test)]
    pub(crate) fn get_num_bytes(&self) -> usize {
        self.held.bytes
    }
}
