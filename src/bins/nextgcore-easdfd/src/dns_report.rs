//! DNS message reports to the SMF (TS 23.548 §6.2.3.2.2), and how long a DNS answer
//! waits for one.
//!
//! The SMF should learn an EAS address before the UE uses it, so the answer waits for
//! the report. But most resolvers give up after a few seconds, and an SMF that hangs
//! must not stop the DNS of its subscribers (#3048). So the wait has a short limit.
//! After it the answer goes out, and the report goes on in the background. When the
//! reports to one SMF keep failing, the answers do not wait for that SMF for a while.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use tokio::sync::Semaphore;

use crate::metrics;

/// Default of `easdf.dns.report_wait_ms`.
pub const DEFAULT_REPORT_WAIT: Duration = Duration::from_millis(300);

/// A report is given up after this time.
const REPORT_TIMEOUT: Duration = Duration::from_secs(5);

/// At most this many reports are being sent; the next one is dropped and counted.
const MAX_REPORTS_IN_FLIGHT: usize = 256;

/// After this many failed waits in a row, answers stop waiting for an SMF.
const FAILURES_BEFORE_PAUSE: u32 = 3;

/// How long they do not wait. The first report after it is waited for again.
const PAUSE: Duration = Duration::from_secs(30);

/// At most this many SMFs with failures are remembered.
const MAX_FAILING_PEERS: usize = 1024;

static IN_FLIGHT: Semaphore = Semaphore::const_new(MAX_REPORTS_IN_FLIGHT);

/// The failed waits of one SMF.
#[derive(Debug, Clone, Copy)]
struct Failing {
    in_a_row: u32,
    last: Instant,
}

/// The SMFs whose last report failed or was late, by `host:port`. One success removes
/// the entry.
#[derive(Debug, Default)]
struct FailingPeers(HashMap<String, Failing>);

impl FailingPeers {
    fn paused(&self, peer: &str, now: Instant) -> bool {
        self.0.get(peer).is_some_and(|f| {
            f.in_a_row >= FAILURES_BEFORE_PAUSE && now.saturating_duration_since(f.last) < PAUSE
        })
    }

    fn succeeded(&mut self, peer: &str) {
        self.0.remove(peer);
    }

    fn failed(&mut self, peer: &str, now: Instant) {
        if self.0.len() >= MAX_FAILING_PEERS && !self.0.contains_key(peer) {
            self.0
                .retain(|_, f| now.saturating_duration_since(f.last) < PAUSE);
            if self.0.len() >= MAX_FAILING_PEERS {
                return;
            }
        }
        let entry = self.0.entry(peer.to_string()).or_insert(Failing {
            in_a_row: 0,
            last: now,
        });
        entry.in_a_row = entry.in_a_row.saturating_add(1);
        entry.last = now;
    }
}

fn failing_peers() -> MutexGuard<'static, FailingPeers> {
    static PEERS: OnceLock<Mutex<FailingPeers>> = OnceLock::new();
    PEERS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// Send `body` to `notify_uri`, and return when it is delivered or after
/// `easdf.dns.report_wait_ms`. A failure is logged and counted: the DNS answer does not
/// depend on it. An SMF that does not know `context` any more has it removed (TS 29.556
/// §5.2.2.5.1).
pub async fn send(notify_uri: &str, context: &str, body: serde_json::Value) {
    let wait = crate::easdf_self()
        .read()
        .map(|c| c.report_wait())
        .unwrap_or_default();
    let shown = nextgcore_sbi::log_redact::redact_last_segment(notify_uri);
    let to = match nextgcore_sbi::callback::CallbackUri::new(notify_uri) {
        Ok(to) => to,
        Err(why) => {
            log::warn!("No DNS message report to {shown}: {why}");
            metrics::REPORTS.inc(&["failed"]);
            return;
        }
    };
    let Ok(permit) = IN_FLIGHT.try_acquire() else {
        log::debug!("DNS message report to {shown} dropped: too many are being sent");
        metrics::REPORTS.inc(&["dropped"]);
        return;
    };
    let peer = to.origin();
    let client = nextgcore_sbi::client::SbiClient::new(to.client_config());
    let context = context.to_string();
    let sending = tokio::spawn(async move {
        let _permit = permit;
        let post = client.notify_json(
            nextgcore_sbi::callback::Callback::NEASDF_DNS_CONTEXT,
            to.path(),
            &body,
        );
        let (result, answered) = match tokio::time::timeout(REPORT_TIMEOUT, post).await {
            Ok(Ok(resp)) if (200..300).contains(&resp.status) => {
                log::debug!("DNS message report delivered to {shown}");
                ("delivered", true)
            }
            Ok(Ok(resp)) => {
                log::warn!("DNS message report to {shown} refused: {}", resp.status);
                if resp.status == 404 && says_context_is_unknown(&resp) {
                    let easdf = crate::easdf_self();
                    if easdf
                        .read()
                        .is_ok_and(|c| c.dns_context_remove(&context).is_some())
                    {
                        log::info!("DNS context {context} removed: its SMF does not know it");
                        metrics::CONTEXTS_REMOVED.inc(&["unknown_to_smf"]);
                    }
                }
                ("refused", true)
            }
            Ok(Err(e)) => {
                log::warn!("DNS message report to {shown} failed: {e}");
                ("failed", false)
            }
            Err(_) => {
                log::warn!("DNS message report to {shown}: no answer in {REPORT_TIMEOUT:?}");
                ("failed", false)
            }
        };
        metrics::REPORTS.inc(&[result]);
        answered
    });

    if wait.is_zero() || failing_peers().paused(&peer, Instant::now()) {
        metrics::REPORT_WAITS.inc(&["skipped"]);
        return;
    }
    // A timeout drops the handle, not the task: the report goes on.
    let outcome = match tokio::time::timeout(wait, sending).await {
        Ok(Ok(true)) => "in_time",
        Ok(_) => "failed",
        Err(_) => "late",
    };
    metrics::REPORT_WAITS.inc(&[outcome]);
    if outcome == "in_time" {
        failing_peers().succeeded(&peer);
    } else {
        failing_peers().failed(&peer, Instant::now());
    }
}

/// Whether a 404 has the application error DNS_CONTEXT_NOT_FOUND (TS 29.556 Table 6.1.7.3-1).
fn says_context_is_unknown(resp: &nextgcore_sbi::message::SbiResponse) -> bool {
    let body = resp.http.content.as_deref().unwrap_or_default();
    serde_json::from_str::<serde_json::Value>(body)
        .is_ok_and(|problem| problem["cause"] == "DNS_CONTEXT_NOT_FOUND")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Three failures in a row pause the wait, for a limited time; one success ends the
    /// count. Other peers are not affected.
    #[test]
    fn repeated_failures_of_one_peer_pause_the_wait_3048() {
        let mut peers = FailingPeers::default();
        let now = Instant::now();
        peers.failed("a:1", now);
        peers.failed("a:1", now);
        assert!(!peers.paused("a:1", now));
        peers.succeeded("a:1");
        for _ in 0..3 {
            peers.failed("a:1", now);
        }
        assert!(peers.paused("a:1", now));
        assert!(!peers.paused("b:1", now));
        let later = now + PAUSE;
        assert!(!peers.paused("a:1", later), "it is tried again");
        peers.failed("a:1", later);
        assert!(peers.paused("a:1", later), "one more failure is enough");
    }

    /// The table of failing peers has a limit.
    #[test]
    fn the_failing_peers_are_bounded_3048() {
        let mut peers = FailingPeers::default();
        let now = Instant::now();
        for i in 0..MAX_FAILING_PEERS + 10 {
            peers.failed(&format!("peer:{i}"), now);
        }
        assert_eq!(peers.0.len(), MAX_FAILING_PEERS);
        peers.failed("new:1", now + PAUSE);
        assert_eq!(peers.0.len(), 1, "old entries make room");
    }
}
