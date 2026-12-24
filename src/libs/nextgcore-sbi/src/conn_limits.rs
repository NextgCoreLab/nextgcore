//! What one peer may take from an SBI listener (#2911): how long it may keep a
//! connection that does nothing, and how many connections it may hold.
//!
//! A connection costs a file descriptor and a task whether or not it carries
//! requests. A peer that vanished without closing it, or one that opens
//! connections and stays quiet, used to keep both until the process ended.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use nextgcore_metrics::nf::SbiConnectionRefusal;
use tokio::time::Instant;

/// Seconds a peer has to finish the TLS handshake, and then the HTTP/2 preface.
pub const HANDSHAKE_TIMEOUT_ENV: &str = "NEXTGCORE_SBI_HANDSHAKE_TIMEOUT_SECS";
/// Seconds a peer has to send a whole request body.
pub const REQUEST_BODY_TIMEOUT_ENV: &str = "NEXTGCORE_SBI_REQUEST_BODY_TIMEOUT_SECS";
/// Seconds without a frame from the peer before it is sent a PING; at least 60.
pub const PING_INTERVAL_ENV: &str = "NEXTGCORE_SBI_PING_INTERVAL_SECS";
/// Seconds the peer has to answer that PING.
pub const PING_TIMEOUT_ENV: &str = "NEXTGCORE_SBI_PING_TIMEOUT_SECS";
/// Seconds without a request before a connection is closed; 0 is never.
pub const IDLE_TIMEOUT_ENV: &str = "NEXTGCORE_SBI_IDLE_TIMEOUT_SECS";
/// Most connections one listener holds.
pub const MAX_CONNECTIONS_ENV: &str = "NEXTGCORE_SBI_MAX_CONNECTIONS";
/// Most connections one listener holds from one peer address.
pub const MAX_CONNECTIONS_PER_PEER_ENV: &str = "NEXTGCORE_SBI_MAX_CONNECTIONS_PER_PEER";

/// TS 29.500 §5.2.6: "A PING frame shall not be sent more often than every 60 s
/// on each path."
const MIN_PING_INTERVAL: Duration = Duration::from_secs(60);

/// The value of environment variable `name`, or `default` when it is unset or not
/// a whole number.
fn env_number(name: &str, default: u64) -> u64 {
    match std::env::var(name) {
        Err(_) => default,
        Ok(value) => parse_number(name, &value, default),
    }
}

fn parse_number(name: &str, value: &str, default: u64) -> u64 {
    value.trim().parse().unwrap_or_else(|_| {
        log::warn!("{name} is not a whole number; {default} is used");
        default
    })
}

/// [`env_number`] in seconds.
pub(crate) fn env_secs(name: &str, default: Duration) -> Duration {
    Duration::from_secs(env_number(name, default.as_secs()))
}

/// [`env_number`] for a limit that 0 would turn into "refuse everything": 0 is
/// refused like a malformed value.
fn env_nonzero(name: &str, default: u64) -> u64 {
    match env_number(name, default) {
        0 => {
            log::warn!("{name} cannot be 0; {default} is used");
            default
        }
        n => n,
    }
}

/// The connection limits of an [`SbiServer`](crate::server::SbiServer).
/// [`Default`] reads the environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionLimits {
    /// How long a peer has for the TLS handshake, and after it (or at once on a
    /// cleartext listener) for the HTTP/2 preface and SETTINGS.
    pub handshake_timeout: Duration,
    /// How long a peer has to send a whole request body; a slower one is answered
    /// 408.
    pub request_body_timeout: Duration,
    /// How long the peer may be silent before it is sent a PING. Set with
    /// [`ConnectionLimits::with_ping_interval`], which keeps to TS 29.500 §5.2.6.
    pub(crate) ping_interval: Duration,
    /// How long the peer has to answer a PING before the connection is dropped.
    pub ping_timeout: Duration,
    /// How long a connection may be without a request before the server closes it
    /// with a GOAWAY. `None` is for ever.
    pub idle_timeout: Option<Duration>,
    /// The most connections the listener holds.
    pub max_connections: usize,
    /// The most connections it holds from one address; `None` is half of
    /// `max_connections`. It is that high because an SCP, or a NAT, brings the
    /// requests of many NFs from one address.
    pub max_connections_per_peer: Option<usize>,
}

impl ConnectionLimits {
    /// The defaults, without the environment.
    const BUILT_IN: Self = Self {
        handshake_timeout: Duration::from_secs(10),
        request_body_timeout: Duration::from_secs(30),
        ping_interval: MIN_PING_INTERVAL,
        ping_timeout: Duration::from_secs(20),
        idle_timeout: Some(Duration::from_secs(600)),
        max_connections: 4096,
        max_connections_per_peer: None,
    };

    /// Set the PING interval; less than 60 s becomes 60 s (TS 29.500 §5.2.6).
    pub fn with_ping_interval(mut self, interval: Duration) -> Self {
        self.ping_interval = interval.max(MIN_PING_INTERVAL);
        self
    }

    fn from_env() -> Self {
        let d = Self::BUILT_IN;
        let secs =
            |name, default: Duration| Duration::from_secs(env_nonzero(name, default.as_secs()));
        let idle = env_secs(IDLE_TIMEOUT_ENV, d.idle_timeout.unwrap_or_default());
        Self {
            handshake_timeout: secs(HANDSHAKE_TIMEOUT_ENV, d.handshake_timeout),
            request_body_timeout: secs(REQUEST_BODY_TIMEOUT_ENV, d.request_body_timeout),
            ping_timeout: secs(PING_TIMEOUT_ENV, d.ping_timeout),
            idle_timeout: (!idle.is_zero()).then_some(idle),
            max_connections: env_nonzero(MAX_CONNECTIONS_ENV, d.max_connections as u64) as usize,
            max_connections_per_peer: match env_number(MAX_CONNECTIONS_PER_PEER_ENV, 0) {
                0 => None,
                n => Some(n as usize),
            },
            ..d
        }
        .with_ping_interval(secs(PING_INTERVAL_ENV, d.ping_interval))
    }
}

impl Default for ConnectionLimits {
    fn default() -> Self {
        static FROM_ENV: OnceLock<ConnectionLimits> = OnceLock::new();
        *FROM_ENV.get_or_init(Self::from_env)
    }
}

/// How many connections the SBI listeners of this process may hold together, so
/// that at least half of the file descriptors that were free when the first one
/// started stay for what the process opens itself (its SBI clients, database,
/// files). `None` when the system does not say (no `/proc`).
fn descriptor_budget() -> Option<usize> {
    static BUDGET: OnceLock<Option<usize>> = OnceLock::new();
    *BUDGET.get_or_init(|| {
        let limits = std::fs::read_to_string("/proc/self/limits").ok()?;
        let open = std::fs::read_dir("/proc/self/fd").ok()?.count();
        let budget = budget_for(&limits, open)?;
        log::info!("SBI listeners of this process hold at most {budget} connections in all");
        Some(budget)
    })
}

/// Half of the descriptors still free, given `/proc/self/limits` and the number
/// open. `None` for an unlimited or unreadable limit.
fn budget_for(limits: &str, open: usize) -> Option<usize> {
    let soft = limits
        .lines()
        .find_map(|l| l.strip_prefix("Max open files"))?
        .split_whitespace()
        .next()?
        .parse::<usize>()
        .ok()?;
    Some((soft.saturating_sub(open) / 2).max(1))
}

/// Connections held by all SBI listeners of this process.
static HELD_BY_PROCESS: AtomicUsize = AtomicUsize::new(0);

/// How often a listener reports refused connections.
const REFUSAL_LOG_INTERVAL: Duration = Duration::from_secs(60);

/// The connections one listener holds.
pub(crate) struct ConnectionTable {
    max: usize,
    max_per_peer: usize,
    budget: Option<usize>,
    held: Mutex<Held>,
}

#[derive(Default)]
struct Held {
    total: usize,
    per_peer: HashMap<IpAddr, usize>,
    /// When a refusal was last logged, and how many there were since.
    logged: Option<Instant>,
    unlogged: u64,
}

impl ConnectionTable {
    pub(crate) fn new(limits: &ConnectionLimits) -> Arc<Self> {
        Self::with_budget(limits, descriptor_budget())
    }

    fn with_budget(limits: &ConnectionLimits, budget: Option<usize>) -> Arc<Self> {
        let max = limits.max_connections.min(budget.unwrap_or(usize::MAX));
        let half = max.div_ceil(2);
        Arc::new(Self {
            max,
            max_per_peer: limits.max_connections_per_peer.unwrap_or(half),
            budget,
            held: Mutex::default(),
        })
    }

    fn held(&self) -> MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Take a place for a connection from `peer`, or `None` when it is refused:
    /// that is counted, and logged at most once a minute.
    pub(crate) fn admit(self: &Arc<Self>, peer: IpAddr, listener: &str) -> Option<Admitted> {
        let peer = peer.to_canonical();
        let mut held = self.held();
        let from_peer = held.per_peer.get(&peer).copied().unwrap_or(0);
        let refusal = if from_peer >= self.max_per_peer {
            Some(SbiConnectionRefusal::Peer)
        } else if held.total >= self.max {
            Some(SbiConnectionRefusal::Total)
        } else if HELD_BY_PROCESS.fetch_add(1, Ordering::Relaxed)
            >= self.budget.unwrap_or(usize::MAX)
        {
            HELD_BY_PROCESS.fetch_sub(1, Ordering::Relaxed);
            Some(SbiConnectionRefusal::Descriptors)
        } else {
            None
        };
        if let Some(refusal) = refusal {
            nextgcore_metrics::nf::record_sbi_connection_refusal(refusal);
            held.unlogged += 1;
            if held
                .logged
                .is_none_or(|at| at.elapsed() >= REFUSAL_LOG_INTERVAL)
            {
                log::warn!(
                    "SBI server on {listener}: {} connection(s) refused, the last one from \
                     {peer} ({}): it holds {from_peer} of {} for one peer, the listener {} of {}",
                    held.unlogged,
                    refusal.label(),
                    self.max_per_peer,
                    held.total,
                    self.max
                );
                held.logged = Some(Instant::now());
                held.unlogged = 0;
            }
            return None;
        }
        held.total += 1;
        *held.per_peer.entry(peer).or_default() += 1;
        drop(held);
        nextgcore_metrics::nf::sbi_connection_opened();
        Some(Admitted {
            table: Arc::clone(self),
            peer,
        })
    }
}

/// The place of one connection; dropping it gives the place back.
pub(crate) struct Admitted {
    table: Arc<ConnectionTable>,
    peer: IpAddr,
}

impl Drop for Admitted {
    fn drop(&mut self) {
        let mut held = self.table.held();
        held.total -= 1;
        if let Some(n) = held.per_peer.get_mut(&self.peer) {
            *n -= 1;
            if *n == 0 {
                held.per_peer.remove(&self.peer);
            }
        }
        drop(held);
        HELD_BY_PROCESS.fetch_sub(1, Ordering::Relaxed);
        nextgcore_metrics::nf::sbi_connection_closed();
    }
}

/// The requests in progress on one connection, and when the last one ended.
pub(crate) struct Activity(Mutex<(usize, Instant)>);

impl Activity {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self(Mutex::new((0, Instant::now()))))
    }

    fn state(&self) -> MutexGuard<'_, (usize, Instant)> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Count a request until the guard is dropped.
    pub(crate) fn request(self: &Arc<Self>) -> InProgress {
        self.state().0 += 1;
        InProgress(Arc::clone(self))
    }

    /// Since when there has been no request, `None` while there is one.
    pub(crate) fn idle_since(&self) -> Option<Instant> {
        let state = self.state();
        (state.0 == 0).then_some(state.1)
    }
}

pub(crate) struct InProgress(Arc<Activity>);

impl Drop for InProgress {
    fn drop(&mut self) {
        let mut state = self.0.state();
        state.0 -= 1;
        state.1 = Instant::now();
    }
}

#[cfg(test)]
#[path = "conn_limits_tests.rs"]
mod wire_tests;

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: &str =
        "Limit                     Soft Limit           Hard Limit           Units     \n\
         Max processes             127436               127436               processes \n\
         Max open files            1024                 524288               files     \n";

    #[test]
    fn half_of_the_free_descriptors_are_for_connections() {
        assert_eq!(budget_for(LIMITS, 24), Some(500));
        assert_eq!(budget_for(LIMITS, 2000), Some(1), "never none at all");
        let unlimited = LIMITS.replace("1024  ", "unlimited");
        assert_eq!(budget_for(&unlimited, 24), None);
        assert_eq!(budget_for("", 24), None);
    }

    /// One address gets half of the places, so it cannot shut out the others, and
    /// a closed connection gives its place back.
    #[test]
    fn one_peer_cannot_take_every_place() {
        let mut limits = ConnectionLimits::BUILT_IN;
        limits.max_connections = 4;
        let table = ConnectionTable::with_budget(&limits, None);
        let a: IpAddr = "192.0.2.1".parse().unwrap();
        let a_mapped: IpAddr = "::ffff:192.0.2.1".parse().unwrap();
        let b: IpAddr = "192.0.2.2".parse().unwrap();
        let c: IpAddr = "192.0.2.3".parse().unwrap();
        let first = table.admit(a, "test").expect("first of a");
        let _second = table.admit(a_mapped, "test").expect("second of a");
        assert!(table.admit(a, "test").is_none(), "a has its half");
        let _b1 = table.admit(b, "test").expect("b is served");
        let _b2 = table.admit(b, "test").expect("b is served");
        assert!(table.admit(c, "test").is_none(), "the listener is full");
        drop(first);
        assert!(table.admit(c, "test").is_some(), "a place came free");
        assert_eq!(table.held().per_peer.len(), 2, "no entry stays for c");
    }

    #[test]
    fn the_descriptor_budget_lowers_both_limits() {
        let table = ConnectionTable::with_budget(&ConnectionLimits::BUILT_IN, Some(100));
        assert_eq!((table.max, table.max_per_peer), (100, 50));
    }

    #[test]
    fn a_ping_interval_is_never_below_60_s() {
        let limits = ConnectionLimits::BUILT_IN;
        let set = |s| {
            limits
                .with_ping_interval(Duration::from_secs(s))
                .ping_interval
        };
        assert_eq!(set(5), Duration::from_secs(60));
        assert_eq!(set(90), Duration::from_secs(90));
    }

    #[test]
    fn a_malformed_value_gives_the_default() {
        assert_eq!(parse_number("X", " 7 ", 3), 7);
        for bad in ["", "7s", "-1", "1.5"] {
            assert_eq!(parse_number("X", bad, 3), 3, "{bad:?}");
        }
    }
}
