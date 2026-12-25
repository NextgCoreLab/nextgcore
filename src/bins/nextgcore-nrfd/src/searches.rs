//! Search results that did not fit in one answer, kept for a while for the consumer to
//! read the rest (TS 29.510 §6.2.3.3, §6.2.3.4 and `searchId` in Table 6.2.6.2.2-1).

use crate::nnrf_handler::same_nf_instance_id;
use serde_json::Value;
use std::collections::HashMap;
use std::ops::Range;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

/// The bytes of all stored results together. A result for which there is no room is not
/// stored: the answer then has `numNfInstComplete` and no `searchId`. Our value.
const MAX_BYTES: usize = 32 * 1024 * 1024;
/// How many results are stored for one consumer, and their bytes together; the next takes
/// the place of its oldest ones. The consumers without a proven identity count as one. Our
/// values.
const MAX_SEARCHES_PER_CONSUMER: usize = 16;
const MAX_BYTES_PER_CONSUMER: usize = 8 * 1024 * 1024;
/// How many are stored in all. Our value.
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
    /// Returns its `searchId`, or `None` when there is no room for it.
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
        let mut held: usize = by_id.values().map(|s| s.bytes).sum();
        let mut own: Vec<(Instant, usize, String)> = by_id
            .iter()
            .filter(|(_, s)| s.owner.as_deref() == owner)
            .map(|(id, s)| (s.stored, s.bytes, id.clone()))
            .collect();
        own.sort_unstable();
        let (mut left, mut own_bytes) = (own.len(), own.iter().map(|s| s.1).sum::<usize>());
        let mut replaced = own.iter();
        while left >= MAX_SEARCHES_PER_CONSUMER || own_bytes + bytes > MAX_BYTES_PER_CONSUMER {
            let (_, freed, _) = replaced.next()?;
            left -= 1;
            own_bytes -= freed;
            held -= freed;
        }
        let kept = replaced.len();
        let replaced = &own[..own.len() - kept];
        if by_id.len() - replaced.len() >= MAX_SEARCHES || held + bytes > MAX_BYTES {
            return None;
        }
        for (_, _, id) in replaced {
            by_id.remove(id);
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
