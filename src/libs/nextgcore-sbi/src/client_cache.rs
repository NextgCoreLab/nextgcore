//! A bounded cache of SBI clients (#2921).
//!
//! A client keeps its connections open for the next request to the same peer. Peers
//! come and go (a pod gets a new address on each restart), so a cache that never
//! drops an entry either grows without limit or, once full, serves only the peers it
//! saw first. This one drops the least recently used client instead, and any client
//! that was not asked for during [`IDLE`].
//!
//! Dropping a client from the cache cuts nobody off: a caller holds it by `Arc`, and
//! its connections close when the last holder is done.

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::client::SbiClient;

/// A client nobody asked for during this time goes when a new peer is added.
pub const IDLE: Duration = Duration::from_secs(600);

struct Entry {
    client: Arc<SbiClient>,
    /// When it was last asked for, as a time and as an order among equal times.
    used: (Instant, u64),
}

impl Entry {
    /// Whether a caller holds the client now.
    fn in_use(&self) -> bool {
        Arc::strong_count(&self.client) > 1
    }
}

/// At most `limit` clients, by `K`.
pub struct ClientCache<K> {
    limit: usize,
    uses: u64,
    entries: HashMap<K, Entry>,
}

impl<K: Eq + Hash + Clone> ClientCache<K> {
    /// A cache of at most `limit` clients (at least one).
    pub fn new(limit: usize) -> Self {
        Self {
            limit: limit.max(1),
            uses: 0,
            entries: HashMap::new(),
        }
    }

    /// The client of `key`, which counts as a use of it.
    pub fn get(&mut self, key: &K) -> Option<Arc<SbiClient>> {
        self.uses += 1;
        let entry = self.entries.get_mut(key)?;
        entry.used = (Instant::now(), self.uses);
        Some(Arc::clone(&entry.client))
    }

    /// Keep `client` for `key`, and return the client to use: the one already kept
    /// when another caller was faster, so that both share its connections.
    pub fn insert(&mut self, key: K, client: Arc<SbiClient>) -> Arc<SbiClient> {
        self.insert_at(key, client, Instant::now())
    }

    fn insert_at(&mut self, key: K, client: Arc<SbiClient>, now: Instant) -> Arc<SbiClient> {
        if let Some(kept) = self.get(&key) {
            return kept;
        }
        self.entries
            .retain(|_, e| e.in_use() || now.saturating_duration_since(e.used.0) < IDLE);
        while self.entries.len() >= self.limit {
            // One in use would be dialled again at once, so it goes last.
            let oldest = self
                .entries
                .iter()
                .min_by_key(|(_, e)| (e.in_use(), e.used))
                .map(|(k, _)| k.clone());
            let Some(oldest) = oldest else { break };
            self.entries.remove(&oldest);
        }
        self.entries.insert(
            key,
            Entry {
                client: Arc::clone(&client),
                used: (now, self.uses),
            },
        );
        client
    }

    /// Keep only the clients `keep` accepts.
    pub fn retain(&mut self, mut keep: impl FnMut(&K, &SbiClient) -> bool) {
        self.entries.retain(|k, e| keep(k, &e.client));
    }

    /// The keys with a client.
    pub fn keys(&self) -> impl Iterator<Item = &K> {
        self.entries.keys()
    }

    /// How many clients are kept.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether no client is kept.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Drop every client.
    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(port: u16) -> Arc<SbiClient> {
        Arc::new(SbiClient::with_host_port("127.0.0.1", port))
    }

    #[test]
    fn the_least_recently_used_client_makes_room() {
        let mut cache = ClientCache::new(2);
        cache.insert(1, client(1));
        cache.insert(2, client(2));
        assert!(cache.get(&1).is_some(), "1 is used again");
        cache.insert(3, client(3));
        assert_eq!(cache.len(), 2);
        assert!(cache.get(&2).is_none(), "2 was used longest ago");
        assert!(cache.get(&1).is_some() && cache.get(&3).is_some());
    }

    #[test]
    fn a_client_in_use_goes_last_and_still_works_for_its_holder() {
        let mut cache = ClientCache::new(2);
        let held = cache.insert(1, client(1));
        cache.insert(2, client(2));
        cache.insert(3, client(3));
        assert!(Arc::ptr_eq(&held, &cache.get(&1).expect("kept: in use")));
        assert!(cache.get(&2).is_none());

        // The limit holds also when every client is in use.
        let also = cache.get(&3).expect("kept");
        let _new = cache.insert(4, client(4));
        assert_eq!(cache.len(), 2);
        assert!(cache.get(&4).is_some());
        assert_eq!((held.config().port, also.config().port), (1, 3));
    }

    #[test]
    fn an_idle_client_goes_when_another_peer_comes() {
        let mut cache = ClientCache::new(10);
        let held = cache.insert(1, client(1));
        cache.insert(2, client(2));
        cache.insert_at(3, client(3), Instant::now() + IDLE);
        assert!(cache.get(&2).is_none(), "idle");
        assert!(Arc::ptr_eq(&held, &cache.get(&1).expect("in use")));
        assert!(cache.get(&3).is_some());
    }

    #[test]
    fn two_callers_that_race_share_one_client() {
        let mut cache = ClientCache::new(0);
        let first = cache.insert(1, client(1));
        let second = cache.insert(1, client(1));
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(cache.len(), 1);
    }
}
