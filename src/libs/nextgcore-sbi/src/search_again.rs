//! When the NRF is asked again because no known producer serves a subscriber (#3511).
//!
//! The identity of a subscriber can come from a UE that is not authenticated yet. So such
//! subscribers together cause one search in [`BACK_OFF`], and not one each.

use std::future::Future;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use tokio::time::Instant;

use crate::context::NfInstance;

/// How long the NRF is not asked again, as long as the same producers are known.
pub const BACK_OFF: Duration = Duration::from_secs(10);

/// The longest a request waits for such a search.
const TIMEOUT: Duration = Duration::from_secs(2);

/// The searches for one service.
pub struct SearchAgain {
    /// One at a time: requests that come together ask once.
    turn: tokio::sync::Mutex<()>,
    /// The IDs of the producers known after the last search, and when it ended.
    last: Mutex<Option<(Vec<String>, Instant)>>,
}

impl SearchAgain {
    pub const fn new() -> Self {
        Self {
            turn: tokio::sync::Mutex::const_new(()),
            last: Mutex::new(None),
        }
    }

    /// The `known` producers, after a `search` if none of them `serves` the subscriber and the
    /// last search is not too recent. When none is known at all, each call searches. The search is
    /// on the heap: most calls need none, and it would make the future of every caller larger.
    pub async fn unless_served<K: Future<Output = Vec<NfInstance>>, S: Future<Output = ()>>(
        &self,
        known: impl Fn() -> K,
        serves: impl Fn(&NfInstance) -> bool,
        search: impl FnOnce() -> S,
    ) -> Vec<NfInstance> {
        let mut found = known().await;
        if found.iter().any(&serves) {
            return found;
        }
        if found.is_empty() {
            Box::pin(search()).await;
        } else {
            let _turn = self.turn.lock().await;
            found = known().await;
            if found.iter().any(&serves) || self.is_recent(&found) {
                return found;
            }
            if tokio::time::timeout(TIMEOUT, Box::pin(search()))
                .await
                .is_err()
            {
                log::warn!("the NRF did not answer a new search in {TIMEOUT:?}");
            }
            // Before the next one has its turn.
            return self.searched(known().await, serves);
        }
        self.searched(known().await, serves)
    }

    /// The same for a list of subscribers, each of which can wait: there is also no more than
    /// one search in [`BACK_OFF`] while no producer is known at all.
    pub async fn unless_served_lately<
        K: Future<Output = Vec<NfInstance>>,
        S: Future<Output = ()>,
    >(
        &self,
        known: impl Fn() -> K,
        serves: impl Fn(&NfInstance) -> bool,
        search: impl FnOnce() -> S,
    ) -> Vec<NfInstance> {
        let found = known().await;
        if found.iter().any(&serves) {
            return found;
        }
        let _turn = self.turn.lock().await;
        let found = known().await;
        if found.iter().any(&serves) || self.is_recent(&found) {
            return found;
        }
        if tokio::time::timeout(TIMEOUT, Box::pin(search()))
            .await
            .is_err()
        {
            log::warn!("the NRF did not answer a new search in {TIMEOUT:?}");
        }
        let found = known().await;
        if !found.iter().any(serves) {
            let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
            *last = Some((ids(&found), Instant::now()));
        }
        found
    }

    fn searched(
        &self,
        found: Vec<NfInstance>,
        serves: impl Fn(&NfInstance) -> bool,
    ) -> Vec<NfInstance> {
        if !found.is_empty() && !found.iter().any(serves) {
            let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
            *last = Some((ids(&found), Instant::now()));
        }
        found
    }

    fn is_recent(&self, found: &[NfInstance]) -> bool {
        let last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        last.as_ref()
            .is_some_and(|(known, at)| at.elapsed() < BACK_OFF && *known == ids(found))
    }
}

impl Default for SearchAgain {
    fn default() -> Self {
        Self::new()
    }
}

fn ids(instances: &[NfInstance]) -> Vec<String> {
    let mut ids: Vec<_> = instances.iter().map(|nf| nf.id.clone()).collect();
    ids.sort();
    ids
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::types::NfType;

    /// The known producers, those that the NRF lists, and the number of searches.
    #[derive(Default)]
    struct Nrf {
        known: Mutex<Vec<&'static str>>,
        lists: Mutex<Vec<&'static str>>,
        searches: AtomicUsize,
        takes: Duration,
    }

    impl Nrf {
        fn of(known: &[&'static str]) -> Self {
            Self {
                known: Mutex::new(known.to_vec()),
                lists: Mutex::new(known.to_vec()),
                ..Self::default()
            }
        }

        /// Whether `wanted` is found, and the searches since the last call.
        async fn finds(&self, again: &SearchAgain, wanted: &str) -> (bool, usize) {
            let known = || async {
                let known = self.known.lock().unwrap();
                let instance = |id: &&str| NfInstance::new(*id, NfType::Udm);
                known.iter().map(instance).collect()
            };
            let search = || async {
                self.searches.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(self.takes).await;
                *self.known.lock().unwrap() = self.lists.lock().unwrap().clone();
            };
            let found = again
                .unless_served(known, |nf| nf.id == wanted, search)
                .await;
            let found = found.iter().any(|nf| nf.id == wanted);
            (found, self.searches.swap(0, Ordering::SeqCst))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn subscribers_that_nobody_serves_cause_one_search_in_the_back_off() {
        let (again, nrf) = (SearchAgain::new(), Nrf::of(&["a", "b"]));
        assert_eq!(nrf.finds(&again, "a").await, (true, 0));
        assert_eq!(nrf.finds(&again, "c").await, (false, 1));
        nrf.lists.lock().unwrap().push("c");
        for wanted in ["c", "d", "c"] {
            assert_eq!(nrf.finds(&again, wanted).await, (false, 0));
        }
        tokio::time::advance(BACK_OFF - Duration::from_millis(1)).await;
        assert_eq!(nrf.finds(&again, "c").await, (false, 0));
        tokio::time::advance(Duration::from_millis(1)).await;
        assert_eq!(nrf.finds(&again, "c").await, (true, 1));

        // Another set of producers is a reason to ask at once.
        assert_eq!(nrf.finds(&again, "d").await, (false, 1));
        nrf.known.lock().unwrap().retain(|id| *id != "b");
        assert_eq!(nrf.finds(&again, "b").await, (true, 1));
    }

    #[tokio::test(start_paused = true)]
    async fn requests_that_come_together_search_once_and_do_not_wait_long() {
        let mut nrf = Nrf::of(&["a"]);
        nrf.takes = Duration::from_secs(30);
        let (again, start) = (SearchAgain::new(), Instant::now());
        let (one, two, three) = tokio::join!(
            nrf.finds(&again, "b"),
            nrf.finds(&again, "c"),
            nrf.finds(&again, "b"),
        );
        assert!(!one.0 && !two.0 && !three.0);
        assert_eq!(one.1 + two.1 + three.1, 1);
        assert_eq!(start.elapsed(), TIMEOUT);
    }

    #[tokio::test(start_paused = true)]
    async fn with_no_producer_known_each_request_searches() {
        let (again, nrf) = (SearchAgain::new(), Nrf::default());
        for _ in 0..3 {
            assert_eq!(nrf.finds(&again, "a").await, (false, 1));
        }
        nrf.lists.lock().unwrap().push("a");
        assert_eq!(nrf.finds(&again, "a").await, (true, 1));
    }

    /// Many subscribers that can wait cause one search in the back-off, also when no producer
    /// is known at all.
    #[tokio::test(start_paused = true)]
    async fn many_that_wait_search_once_in_the_back_off_3567() {
        for known in [&[][..], &["b"]] {
            let (again, nrf) = (SearchAgain::new(), Nrf::of(known));
            let searches = || nrf.searches.load(Ordering::SeqCst);
            let find = || async {
                let known = || async {
                    let known = nrf.known.lock().unwrap();
                    let instance = |id: &&str| NfInstance::new(*id, NfType::Udm);
                    known.iter().map(instance).collect()
                };
                let search = || async {
                    nrf.searches.fetch_add(1, Ordering::SeqCst);
                    *nrf.known.lock().unwrap() = nrf.lists.lock().unwrap().clone();
                };
                let serves = |nf: &NfInstance| nf.id == "a";
                let found = again.unless_served_lately(known, serves, search).await;
                found.iter().any(serves)
            };
            for _ in 0..100 {
                assert!(!find().await);
            }
            assert_eq!(searches(), 1, "{known:?}");
            nrf.lists.lock().unwrap().push("a");
            assert!(!find().await);
            tokio::time::advance(BACK_OFF).await;
            assert!(find().await && find().await);
            assert_eq!(searches(), 2, "{known:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_first_search_counts_too() {
        let (again, nrf) = (SearchAgain::new(), Nrf::default());
        nrf.lists.lock().unwrap().push("a");
        assert_eq!(nrf.finds(&again, "b").await, (false, 1));
        assert_eq!(nrf.finds(&again, "b").await, (false, 0));
    }
}
