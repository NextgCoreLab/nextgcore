//! Keeps an N32-f context with every configured peer SEPP.
//!
//! One task for each `--peer-sepp` starts the N32-c handshake, again after a
//! failure, and again when the context is gone: the peer SEPP answered
//! `CONTEXT_NOT_FOUND` (TS 29.573 Table 6.2.4.2.2-2), for example after a
//! restart, or ended the context with `n32f-terminate`. It also replaces a PRINS
//! context before the SEQ values of its keys are used up. When this SEPP stops, [`end`]
//! ends the contexts.

use std::time::Duration;

use nextgcore_sbi::server::SbiServer;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::context::{sepp_self, SeppNode};
use crate::n32_server::{
    configure_peer, initiate_n32c_handshake, terminate_contexts, wait_for_node, HandshakeError,
    N32TlsConfig,
};

/// The time between two handshakes with a peer that this SEPP starts: this at
/// first, then twice as long each time, up to [`MAX_DELAY`].
const FIRST_DELAY: Duration = Duration::from_secs(1);
const MAX_DELAY: Duration = Duration::from_secs(60);

/// How long the end of this SEPP waits for the answers to `n32f-terminate`.
const TERMINATE_LIMIT: Duration = Duration::from_secs(2);

/// When the next handshake with a peer may start. A context that is good for
/// less than [`MAX_DELAY`] counts like a failure: a peer SEPP that answers every
/// handshake and then refuses every message gets no more handshakes than one
/// that does not answer.
#[derive(Debug, Default)]
struct Backoff {
    delay: Option<Duration>,
    next: Option<Instant>,
    /// The end of the last handshake, if it made a context.
    good_since: Option<Instant>,
}

impl Backoff {
    /// The time from `now` until the next handshake may start.
    fn wait(&mut self, now: Instant) -> Duration {
        let good = |since: Instant| now.saturating_duration_since(since) >= MAX_DELAY;
        if self.good_since.is_some_and(good) {
            *self = Self::default();
        }
        self.next
            .map_or(Duration::ZERO, |next| next.saturating_duration_since(now))
    }

    /// A handshake ended at `now`. `share`, of 0 to 1, shortens the delay by up
    /// to a quarter, so that SEPPs do not all call a peer at the same moment.
    /// Returns the earliest start of the next one.
    fn ended(&mut self, result: Result<(), &HandshakeError>, now: Instant, share: f64) -> Instant {
        let delay = match (result, self.delay) {
            (Err(HandshakeError::NotAllowed(_)), _) => MAX_DELAY,
            (_, None) => FIRST_DELAY,
            (_, Some(delay)) => (2 * delay).min(MAX_DELAY),
        };
        let next = now + delay.mul_f64(1.0 - share.clamp(0.0, 1.0) / 4.0);
        self.delay = Some(delay);
        self.next = Some(next);
        self.good_since = result.is_ok().then_some(now);
        next
    }
}

/// Keep an N32-f context with the peer SEPP `fqdn`, until the task is aborted.
/// A handshake that the peer completes serves as well, and ends the waiting.
pub async fn keep_established(fqdn: String, api_root: String, tls: Option<N32TlsConfig>) {
    let node_id = match configure_peer(&fqdn, &api_root) {
        Ok(node) => node.id,
        Err(e) => {
            log::error!("Peer SEPP [{fqdn}]: {e}");
            return;
        }
    };
    let mut backoff = Backoff::default();
    let mut seen = 0;
    let mut last_error = String::new();
    let wanted = |node: &SeppNode| node.needs_handshake() || node.renewal_due;
    while let Some(node) = wait_for_node(node_id, Duration::MAX, wanted).await {
        if node.handshakes > seen {
            // The peer has completed one since the last one of this SEPP.
            backoff = Backoff::default();
        }
        if node.handshakes > 0 && node.needs_handshake() && last_error.is_empty() {
            log::warn!("Peer SEPP [{fqdn}]: the N32-f context is gone, negotiating again");
        }
        let wait = backoff.wait(Instant::now());
        if wait_for_node(node_id, wait, |node| !wanted(node))
            .await
            .is_some()
        {
            last_error.clear();
            continue;
        }
        let result = initiate_n32c_handshake(&fqdn, &api_root, tls.as_ref()).await;
        let next = backoff.ended(
            result.as_ref().map(|_| ()),
            Instant::now(),
            rand::random::<f64>(),
        );
        match result {
            Ok(_) => last_error.clear(),
            Err(e) => {
                let error = e.to_string();
                if error == last_error {
                    log::debug!("Peer SEPP [{fqdn}] handshake failed again: {error}");
                } else {
                    log::error!("Peer SEPP [{fqdn}] handshake failed, trying again: {error}");
                }
                last_error = error;
            }
        }
        if let Ok(context) = sepp_self().read() {
            context.node_set_next_handshake(node_id, next);
            seen = context.node_find(node_id).map_or(0, |node| node.handshakes);
        }
    }
}

/// End N32 when this SEPP stops: the tasks of [`keep_established`], the listener, and then
/// the PRINS contexts. A peer negotiates again as soon as its context has ended, and must
/// not get another one from this SEPP.
pub async fn end(links: Vec<JoinHandle<()>>, listener: Option<SbiServer>) {
    for link in links {
        link.abort();
        let _ = link.await;
    }
    if let Some(listener) = listener {
        let _ = listener.stop().await;
        log::info!("N32 listener stopped");
    }
    terminate_contexts(TERMINATE_LIMIT).await;
}

/// The SEPP's `/metrics` body.
pub fn render_prometheus() -> String {
    use nextgcore_metrics::nf;
    let mut out = nf::render_common(&nf::NfIdentity {
        nf: "sepp",
        version: env!("CARGO_PKG_VERSION"),
        nrf_client: false,
    });
    let name = "sepp_n32_peer_established";
    let help = "Whether there is an N32-f context with the peer SEPP (1) or not (0)";
    nf::write_header(&mut out, name, "gauge", help);
    let mut nodes = sepp_self()
        .read()
        .map(|context| context.node_list())
        .unwrap_or_default();
    nodes.sort_by_key(|node| node.id);
    for node in nodes {
        let labels = nf::labels(&[("peer", &node.receiver)]);
        let value = u8::from(!node.needs_handshake());
        out.push_str(&format!("{name}{labels} {value}\n"));
    }
    crate::rate_limit::render_metrics(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: Duration = Duration::from_secs(1);

    /// The waits of a peer whose handshakes all end with `result`.
    fn waits(result: Result<(), HandshakeError>, count: usize) -> Vec<u64> {
        let mut backoff = Backoff::default();
        let mut now = Instant::now();
        (0..count)
            .map(|_| {
                let wait = backoff.wait(now);
                now += wait;
                backoff.ended(result.as_ref().copied(), now, 0.0);
                wait.as_secs()
            })
            .collect()
    }

    #[test]
    fn the_time_between_handshakes_doubles_up_to_a_minute() {
        let doubling = vec![0, 1, 2, 4, 8, 16, 32, 60, 60];
        assert_eq!(waits(Err("down".into()), 9), doubling);
        // A context that is refused at once is no better.
        assert_eq!(waits(Ok(()), 8), doubling[..8]);
        let refused = HandshakeError::NotAllowed(String::new());
        assert_eq!(waits(Err(refused), 3), [0, 60, 60]);
    }

    #[test]
    fn a_context_that_was_good_for_a_minute_is_renewed_at_once() {
        let mut backoff = Backoff::default();
        let now = Instant::now();
        backoff.ended(Err(&"down".into()), now, 0.0);
        backoff.ended(Ok(()), now, 0.0);
        assert_eq!(backoff.wait(now + SECOND), SECOND);
        assert_eq!(backoff.wait(now + MAX_DELAY), Duration::ZERO);
        assert_eq!(backoff.ended(Ok(()), now, 0.0), now + SECOND);
    }

    #[test]
    fn the_delay_is_shortened_by_a_quarter_at_most() {
        let now = Instant::now();
        let next = |share| Backoff::default().ended(Ok(()), now, share) - now;
        assert_eq!(next(0.0), SECOND);
        assert_eq!(next(1.0), SECOND * 3 / 4);
        assert_eq!(next(7.0), SECOND * 3 / 4);
    }
}
