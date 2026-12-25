//! Search results that did not fit in one answer, kept for a while for the consumer to
//! read the rest (TS 29.510 §6.2.3.3, §6.2.3.4 and `searchId` in Table 6.2.6.2.2-1).

use crate::nnrf_handler::same_nf_instance_id;
use serde_json::Value;
use std::collections::HashMap;
use std::ops::Range;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

/// The bytes of all stored results together; the oldest go to make room. Our value.
const MAX_BYTES: usize = 32 * 1024 * 1024;
/// How many results are stored for one consumer, and their bytes together; the next takes
/// the place of its oldest ones. A single result over the bytes is not stored: the answer
/// then has `numNfInstComplete` and no `searchId`. The consumers without a proven identity
/// count as one. Our values.
const MAX_SEARCHES_PER_CONSUMER: usize = 16;
const MAX_BYTES_PER_CONSUMER: usize = 8 * 1024 * 1024;
/// How many are stored in all; the oldest go too. Our value.
const MAX_SEARCHES: usize = 1024;

struct Search {
    /// The proven identity of the consumer the search was made for.
    owner: Option<String>,
    stored: Instant,
    ends: Instant,
    /// The matching profiles as JSON, and which of them the answer had.
    profiles: Vec<Box<str>>,
    answered: Range<usize>,
    bytes: usize,
}

/// The stored results.
#[derive(Default)]
pub struct Searches {
    by_id: Mutex<HashMap<String, Search>>,
}

/// Which part of a stored result is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    /// `/searches/{searchId}`: what the answer of the search had.
    Answered,
    /// `/searches/{searchId}/complete`: every NF that matched.
    Complete,
}

/// The results this NRF has stored.
pub fn searches() -> &'static Searches {
    static SEARCHES: LazyLock<Searches> = LazyLock::new(Searches::default);
    &SEARCHES
}

impl Searches {
    /// Store the result of a search, of which the answer has `answered`, for `lifetime`.
    /// Returns its `searchId`, or `None` when it is too large to be stored.
    pub fn store(
        &self,
        owner: Option<&str>,
        matches: &[Value],
        answered: Range<usize>,
        lifetime: Duration,
        now: Instant,
    ) -> Option<String> {
        let mut bytes = 0;
        let mut profiles = Vec::with_capacity(matches.len());
        for profile in matches {
            let profile = profile.to_string().into_boxed_str();
            bytes += profile.len();
            if bytes > MAX_BYTES_PER_CONSUMER {
                return None;
            }
            profiles.push(profile);
        }

        let mut by_id = self.by_id.lock().unwrap_or_else(|e| e.into_inner());
        by_id.retain(|_, s| s.ends > now);
        let mut oldest: Vec<(Instant, String, usize, bool)> = by_id
            .iter()
            .map(|(id, s)| (s.stored, id.clone(), s.bytes, s.owner.as_deref() == owner))
            .collect();
        oldest.sort_unstable();
        let count = |own_only: bool| {
            let counted = oldest.iter().filter(|(_, _, _, own)| *own || !own_only);
            counted.fold((0, 0), |(n, held), s| (n + 1, held + s.2))
        };
        let ((mut own, mut own_bytes), (mut all, mut all_bytes)) = (count(true), count(false));
        // The consumer's own oldest results make room first, so that it takes the place of
        // another only when the whole store is full.
        for own_only in [true, false] {
            for (_, id, freed, is_own) in &oldest {
                let full = if own_only {
                    own >= MAX_SEARCHES_PER_CONSUMER || own_bytes + bytes > MAX_BYTES_PER_CONSUMER
                } else {
                    all >= MAX_SEARCHES || all_bytes + bytes > MAX_BYTES
                };
                if !full {
                    break;
                }
                if (own_only && !is_own) || by_id.remove(id).is_none() {
                    continue;
                }
                (all, all_bytes) = (all - 1, all_bytes - freed);
                if *is_own {
                    (own, own_bytes) = (own - 1, own_bytes - freed);
                }
            }
        }
        let id = uuid::Uuid::new_v4().to_string();
        let search = Search {
            owner: owner.map(String::from),
            stored: now,
            ends: now + lifetime,
            profiles,
            answered,
            bytes,
        };
        by_id.insert(id.clone(), search);
        Some(id)
    }

    /// The `StoredSearchResult` of a search as JSON, and for how long it stays. `None`
    /// when there is no such search, or when it is not for `reader`.
    ///
    /// Who may read a stored search is our rule, the specification has none: a result was
    /// filtered by what its consumer may see. So the proven identity of the reader must be
    /// the one the search was made for. If none was proven then, the random ID decides.
    pub fn read(
        &self,
        id: &str,
        part: Part,
        reader: Option<&str>,
        now: Instant,
    ) -> Option<(String, Duration)> {
        let by_id = self.by_id.lock().unwrap_or_else(|e| e.into_inner());
        let search = by_id.get(id).filter(|s| s.ends > now)?;
        if let Some(ref owner) = search.owner {
            if !reader.is_some_and(|r| same_nf_instance_id(r, owner)) {
                return None;
            }
        }
        let profiles = match part {
            Part::Answered => &search.profiles[search.answered.clone()],
            Part::Complete => &search.profiles[..],
        };
        let body = format!(r#"{{"nfInstances":[{}]}}"#, profiles.join(","));
        Some((body, search.ends - now))
    }
}

#[cfg(test)]
#[path = "searches_tests.rs"]
mod tests;
