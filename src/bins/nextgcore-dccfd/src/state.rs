//! What outlives this process (#2903): the subscriptions of the consumers, those at the
//! producers with their callback tokens, and the collection profiles, in a JSON file that is
//! written on each change.
//!
//! Without a file, a planned shutdown ends all of it instead ([`end`]): the consumers get a
//! termination notification (TS 23.288 §8.2.4) and the producers a DELETE.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::RwLock;
use std::time::Duration;

use nextgcore_core::state_store::{Loaded, StateStore};
use serde_json::json;

use crate::context::{self, Held};
use crate::{coordination, profiles, spawn_detached};

/// The format of the file.
const VERSION: u64 = 1;

/// How long a shutdown takes at most to tell the consumers and the producers.
const END_LIMIT: Duration = Duration::from_secs(5);

/// The file, and the apiRoot the producers of the stored subscriptions send to.
static STORE: RwLock<Option<(StateStore, Option<String>)>> = RwLock::new(None);

/// The last write failed.
static BEHIND: AtomicBool = AtomicBool::new(false);

/// Keep the state in `path` from now on. What it has is restored; the return is what of it
/// cannot go on: subscriptions of a DCCF that was at another address, or that coordinated.
pub fn attach(path: PathBuf) -> Result<Held, String> {
    let mut store = StateStore::new(Some(path));
    let loaded = store.load().map_err(|e| e.to_string())?;
    let mut lost = Held::default();
    let own = coordination::own_api_root();
    if let Loaded::Snapshot(doc) = loaded {
        if doc["version"] != VERSION {
            return Err(format!(
                "the state file has version {}, this build reads {VERSION}",
                doc["version"]
            ));
        }
        let unreadable = |e: serde_json::Error| format!("the state file cannot be read: {e}");
        let held: Held = serde_json::from_value(doc["held"].clone()).map_err(unreadable)?;
        let stored = serde_json::from_value(doc["profiles"].clone()).map_err(unreadable)?;
        profiles::restore(stored);
        // A producer sends to the address it was given.
        if own.is_some() && doc["apiRoot"] == json!(own) {
            lost = context::dccf_context_restore(held);
        } else {
            log::warn!("[DCCF] coordination is off or this DCCF has another address: the stored subscriptions end");
            lost = held;
        }
    }
    *STORE.write().unwrap_or_else(|e| e.into_inner()) = Some((store, own));
    changed();
    Ok(lost)
}

/// Whether the state is kept in a file.
pub fn kept() -> bool {
    STORE.read().unwrap_or_else(|e| e.into_inner()).is_some()
}

/// Write the state after a change. The caller holds no lock of the context or the profiles.
pub fn changed() {
    let store = STORE.read().unwrap_or_else(|e| e.into_inner());
    let Some((store, own)) = store.as_ref() else {
        return;
    };
    let written = store.persist_with(|| {
        json!({
            "version": VERSION,
            "apiRoot": own,
            "held": context::dccf_context_held(),
            "profiles": profiles::stored(),
        })
    });
    if let Err(e) = &written {
        log::error!("[DCCF] the state is not written, it is tried again: {e}");
    }
    BEHIND.store(written.is_err(), Ordering::SeqCst);
}

/// Write the state again if the last write failed.
pub fn retry() {
    if BEHIND.load(Ordering::SeqCst) {
        changed();
    }
}

/// End `held`: each consumer gets a termination notification and each producer a DELETE,
/// all at the same time. What is not done after [`END_LIMIT`] is left.
pub async fn end(held: Held) {
    if held.subscriptions.is_empty() && held.producers.is_empty() {
        return;
    }
    let (consumers, producers) = (held.subscriptions.len(), held.producers.len());
    log::info!("[DCCF] ending {consumers} subscription(s) and {producers} at producers");
    let mut tasks = Vec::new();
    for sub in held.subscriptions {
        let notif = sub.resource.termination(&crate::rfc3339_now(), &[]);
        tasks.extend(crate::send_to_consumer(sub, notif));
    }
    for uri in held.producers.into_iter().filter_map(|p| p.resource_uri) {
        tasks.push(spawn_detached(async move {
            coordination::delete_producer_subscription(&uri).await
        }));
    }
    let all = async {
        for task in tasks {
            task.await.ok();
        }
    };
    if tokio::time::timeout(END_LIMIT, all).await.is_err() {
        log::warn!("[DCCF] not every consumer and producer answered in time");
    }
}

/// The part of a planned shutdown. Nothing new is accepted after it. With a state file the
/// subscriptions go on with the next start.
pub async fn shut_down() {
    coordination::disable();
    if !kept() {
        end(context::dccf_context_take_all()).await;
    }
}

/// Test-only: no file.
#[cfg(test)]
pub fn detach() {
    *STORE.write().unwrap_or_else(|e| e.into_inner()) = None;
    BEHIND.store(false, Ordering::SeqCst);
}
