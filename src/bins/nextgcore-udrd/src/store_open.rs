//! Opening the subscriber store (MongoDB) at start, and again until it opens
//! (#2964).
//!
//! Meanwhile the UDR answers every request 503. It does not register with the NRF
//! before the store is open: a consumer that discovers it would get nothing else.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use nextgcore_dbi::nextgcore_dbi_init_async;

/// The wait after the first failed attempt; it doubles up to [`MAX_DELAY`].
const FIRST_DELAY: Duration = Duration::from_secs(1);
const MAX_DELAY: Duration = Duration::from_secs(30);

/// Try once to open the store at `db_uri`. `Ok(false)`: it did not answer, and
/// [`open_until`] can go on. `Err`: the URI is not a MongoDB URI, and no other attempt
/// can help.
pub async fn open_first(db_uri: &str) -> anyhow::Result<bool> {
    match nextgcore_dbi_init_async(db_uri.to_string()).await {
        Ok(()) => {
            log::info!("Subscriber store open");
            Ok(true)
        }
        Err(e) if e.is_invalid_uri() => {
            anyhow::bail!("db_uri is not a MongoDB connection URI")
        }
        Err(e) => {
            log::warn!("Subscriber store not open: {e}");
            Ok(false)
        }
    }
}

/// Try to open the store until it opens (`true`) or `shutdown` is set (`false`).
pub async fn open_until(db_uri: &str, shutdown: &Arc<AtomicBool>) -> bool {
    let mut delay = FIRST_DELAY;
    for attempt in 2u64.. {
        let until = tokio::time::Instant::now() + delay;
        while tokio::time::Instant::now() < until {
            if shutdown.load(Ordering::SeqCst) {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        match nextgcore_dbi_init_async(db_uri.to_string()).await {
            Ok(()) => {
                log::info!("Subscriber store open (attempt {attempt})");
                return true;
            }
            Err(e) => {
                delay = (delay * 2).min(MAX_DELAY);
                log::warn!(
                    "Subscriber store not open (attempt {attempt}): {e}. Trying again in {delay:?}"
                );
            }
        }
    }
    false
}
