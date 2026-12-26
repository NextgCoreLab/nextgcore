//! Delivery of notifications to consumers (#3127).
//!
//! A handler queues a notification and answers; it does not wait for the
//! subscribers. Each target address has a queue of its own that one task sends
//! in order, so a consumer never sees an older state after a newer one, and a
//! target that does not answer delays nobody else. At most
//! [`MAX_UNDER_WAY`] requests are under way at a time.
//!
//! A target that did not answer [`FAILURES_TO_PAUSE`] times in a row is paused
//! for [`PAUSE`]: its notifications are dropped, and the first one after the
//! pause is tried again. Delivery is best effort, as it was before.

use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::loggable_target;
use tokio::sync::Semaphore;

/// Notification requests under way at a time, for all targets together.
const MAX_UNDER_WAY: usize = 32;
/// Notifications waiting for one target. The oldest is dropped beyond it.
const MAX_WAITING: usize = 1024;
/// Failures in a row after which a target is paused.
const FAILURES_TO_PAUSE: u32 = 3;
/// How long a target is paused.
const PAUSE: Duration = if cfg!(test) {
    Duration::from_millis(400)
} else {
    Duration::from_secs(60)
};
/// Targets kept before those with nothing to remember are swept out.
const SWEEP_ABOVE: usize = 1024;

struct Notification {
    callback: nextgcore_sbi::callback::Callback,
    kind: &'static str,
    body: serde_json::Value,
}

#[derive(Default)]
struct Target {
    waiting: VecDeque<Notification>,
    /// Whether a task is sending this queue.
    sending: bool,
    failures: u32,
    paused_until: Option<Instant>,
}

fn targets() -> std::sync::MutexGuard<'static, HashMap<String, Target>> {
    static TARGETS: OnceLock<Mutex<HashMap<String, Target>>> = OnceLock::new();
    TARGETS
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// Queue `body` for `target`. False when the target is paused and the
/// notification was dropped.
pub fn send(
    target: &str,
    callback: nextgcore_sbi::callback::Callback,
    kind: &'static str,
    body: serde_json::Value,
) -> bool {
    let mut targets = targets();
    let now = Instant::now();
    if targets.len() >= SWEEP_ABOVE {
        targets.retain(|_, t| t.sending || t.paused_until.is_some_and(|until| until > now));
    }
    let entry = targets.entry(target.to_string()).or_default();
    if entry.paused_until.is_some_and(|until| until > now) {
        log::debug!("{kind}: {} is paused; not sent", loggable_target(target));
        return false;
    }
    if entry.waiting.len() >= MAX_WAITING {
        entry.waiting.pop_front();
        log::warn!(
            "{kind}: {MAX_WAITING} notifications wait for {}; the oldest is dropped",
            loggable_target(target)
        );
    }
    entry.waiting.push_back(Notification {
        callback,
        kind,
        body,
    });
    if !entry.sending {
        entry.sending = true;
        crate::spawn_detached(send_queue(target.to_string()));
    }
    true
}

/// Send what waits for `target`, one after the other, until nothing does.
async fn send_queue(target: String) {
    static UNDER_WAY: Semaphore = Semaphore::const_new(MAX_UNDER_WAY);
    while let Some(next) = next_for(&target) {
        let answered = {
            // The semaphore is never closed.
            let _permit = UNDER_WAY.acquire().await;
            crate::post_notification(&target, next.callback, next.kind, &next.body).await
        };
        record(&target, answered);
    }
}

/// The next notification for `target`, or none, which ends its task.
fn next_for(target: &str) -> Option<Notification> {
    let mut targets = targets();
    let entry = targets.get_mut(target)?;
    let next = entry.waiting.pop_front();
    if next.is_none() {
        entry.sending = false;
        if entry.failures == 0 {
            targets.remove(target);
        }
    }
    next
}

fn record(target: &str, answered: bool) {
    let mut targets = targets();
    let Some(entry) = targets.get_mut(target) else {
        return;
    };
    if answered {
        entry.failures = 0;
        entry.paused_until = None;
        return;
    }
    entry.failures = entry.failures.saturating_add(1);
    if entry.failures >= FAILURES_TO_PAUSE {
        entry.paused_until = Some(Instant::now() + PAUSE);
        let dropped = entry.waiting.len();
        entry.waiting.clear();
        log::warn!(
            "{} did not answer {} notifications in a row; none is sent to it for {} s \
             ({dropped} waiting dropped)",
            loggable_target(target),
            entry.failures,
            PAUSE.as_secs()
        );
    }
}

/// Wait until nothing is queued or under way for `target`.
#[cfg(test)]
pub async fn settled(target: &str) {
    for _ in 0..1500 {
        if targets().get(target).is_none_or(|t| !t.sending) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("notifications for {target} are still under way");
}

#[cfg(test)]
mod tests {
    use super::*;

    const TYPE: nextgcore_sbi::callback::Callback = nextgcore_sbi::callback::Callback::NTSCTSF_ASTI;

    /// A target that does not answer is paused after three failures, and gets
    /// one more try after the pause.
    #[tokio::test]
    async fn a_target_that_does_not_answer_is_paused_3127() {
        // Not a usable URI, so each attempt fails without a peer.
        let target = "http://:0/a_target_that_does_not_answer_3127";
        for n in 0..FAILURES_TO_PAUSE {
            assert!(send(target, TYPE, "test", serde_json::json!(n)), "try {n}");
            settled(target).await;
        }
        assert!(!send(target, TYPE, "test", serde_json::json!("paused")));
        tokio::time::sleep(PAUSE + Duration::from_millis(50)).await;
        assert!(send(
            target,
            TYPE,
            "test",
            serde_json::json!("after the pause")
        ));
        settled(target).await;
        assert!(!send(
            target,
            TYPE,
            "test",
            serde_json::json!("paused again")
        ));
    }

    #[test]
    fn an_answer_clears_the_failures_3127() {
        let target = "an_answer_clears_the_failures_3127";
        targets().entry(target.to_string()).or_default().sending = true;
        for answered in [false, false, true, false, false] {
            record(target, answered);
        }
        assert_eq!(targets()[target].paused_until, None);
        record(target, false);
        assert!(targets()[target].paused_until.is_some());
        targets().remove(target);
    }
}
