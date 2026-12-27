//! A request that ends something at a peer. The peer would keep it, and the AMF forgets it at
//! once: so a request that fails is sent again, off the task that ended it, a limited number
//! of times and for a limited time (#3415, #3699).

use std::future::Future;
use std::time::Duration;

use tokio::sync::Semaphore;

use crate::sbi_path::{retry_peer_update, SbiError, SbiResult};

/// The time limit of one try.
const TRY_LIMIT: Duration = Duration::from_secs(10);
/// The time limit of all the tries together, with the wait for a free place.
const END_LIMIT: Duration = Duration::from_secs(300);

/// Try `end`, which is `what` in the log, until it succeeds or is given up. Each try takes one
/// of `places`, and the wait before the next one takes none.
pub(crate) async fn end_at_peer<Fut>(what: &str, places: &Semaphore, end: impl Fn() -> Fut)
where
    Fut: Future<Output = SbiResult<()>>,
{
    let tries = retry_peer_update(what, || async {
        let _place = places.acquire().await;
        tokio::time::timeout(TRY_LIMIT, end())
            .await
            .unwrap_or(Err(SbiError::Timeout))
    });
    if tokio::time::timeout(END_LIMIT, tries).await.is_err() {
        log::warn!("{what} did not succeed within {END_LIMIT:?}; giving up");
    }
}
