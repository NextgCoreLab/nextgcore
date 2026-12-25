//! Limits on the messages of peer SEPPs (TS 33.501 §5.9.3.2, #2955).
//!
//! "The SEPP shall implement rate-limiting functionalities to defend itself and
//! subsequent NFs against excessive CP signaling." Every message to the N32 listener
//! takes a token of its peer and one of all peers together, for N32-c and N32-f apart.
//! Without one it is answered 429, and nothing of it is looked at or forwarded.
//!
//! The peer is the SEPP that the verified certificate of the connection names, else
//! the address it came from. Behind a roaming hub all SEPPs of the hub are one peer.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};
use std::time::{Duration, Instant};

use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::send_error;

/// The peers counted at once. Any further ones share one limit.
const MAX_PEERS: usize = 4096;

/// How many seconds of messages may come at once after a quiet time.
const BURST_SECONDS: f64 = 2.0;

/// Messages per second; 0 is no limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub peer: u32,
    pub total: u32,
}

/// `--n32c-rate-limit` by default. A peer needs a few messages for each handshake, and
/// one for each N32-f message that it could not read.
pub const DEFAULT_N32C: Limits = Limits {
    peer: 20,
    total: 200,
};
/// `--n32f-rate-limit` by default.
pub const DEFAULT_N32F: Limits = Limits {
    peer: 1000,
    total: 5000,
};

/// The two interfaces between SEPPs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Interface {
    N32c,
    N32f,
}

impl std::str::FromStr for Limits {
    type Err = String;

    /// `<peer>:<total>`.
    fn from_str(text: &str) -> Result<Self, String> {
        let want =
            || format!("{text:?}: want <per peer>:<total> messages per second, 0 for no limit");
        let (peer, total) = text.split_once(':').ok_or_else(want)?;
        let number = |digits: &str| digits.parse::<u32>().map_err(|_| want());
        let limits = Self {
            peer: number(peer)?,
            total: number(total)?,
        };
        if limits.total > 0 && limits.peer > limits.total {
            return Err(format!(
                "{text:?}: the limit of one peer is above that of all peers"
            ));
        }
        Ok(limits)
    }
}

impl std::fmt::Display for Limits {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.peer, self.total)
    }
}

impl Interface {
    /// Where a request path belongs.
    pub fn of(path: &str) -> Self {
        if path.starts_with("/n32c-handshake/") {
            Self::N32c
        } else {
            Self::N32f
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::N32c => "n32c",
            Self::N32f => "n32f",
        }
    }
}

/// Which limit a message is over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Over {
    Peer,
    Total,
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    at: Instant,
}

impl Bucket {
    fn full(rate: u32, now: Instant) -> Self {
        Self {
            tokens: f64::from(rate) * BURST_SECONDS,
            at: now,
        }
    }

    fn refill(&mut self, rate: u32, now: Instant) {
        let rate = f64::from(rate);
        let gained = now.saturating_duration_since(self.at).as_secs_f64() * rate;
        self.tokens = (self.tokens + gained).min(rate * BURST_SECONDS);
        self.at = self.at.max(now);
    }

    fn is_full(&self, rate: u32) -> bool {
        self.tokens >= f64::from(rate) * BURST_SECONDS
    }
}

/// The messages of one interface.
#[derive(Debug)]
struct Meter {
    limits: Limits,
    state: Mutex<State>,
}

#[derive(Debug)]
struct State {
    total: Bucket,
    peers: HashMap<String, Bucket>,
}

impl Meter {
    fn new(limits: Limits, now: Instant) -> Self {
        let total = Bucket::full(limits.total, now);
        let peers = HashMap::new();
        Self {
            limits,
            state: Mutex::new(State { total, peers }),
        }
    }

    /// Take a token for a message of `peer`. One that is over the limit of all peers
    /// costs its peer nothing.
    fn take(&self, peer: &str, now: Instant) -> Result<(), Over> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let State { total, peers } = &mut *state;
        let Limits { peer: rate, .. } = self.limits;
        let mut own = None;
        if rate > 0 {
            if !peers.contains_key(peer) && peers.len() >= MAX_PEERS {
                peers.retain(|_, b| {
                    b.refill(rate, now);
                    !b.is_full(rate)
                });
            }
            let known = peers.contains_key(peer) || peers.len() < MAX_PEERS;
            let name = if known { peer } else { "" };
            let bucket = peers
                .entry(name.to_string())
                .or_insert_with(|| Bucket::full(rate, now));
            bucket.refill(rate, now);
            if bucket.tokens < 1.0 {
                return Err(Over::Peer);
            }
            own = Some(bucket);
        }
        if self.limits.total > 0 {
            total.refill(self.limits.total, now);
            if total.tokens < 1.0 {
                return Err(Over::Total);
            }
            total.tokens -= 1.0;
        }
        if let Some(bucket) = own {
            bucket.tokens -= 1.0;
        }
        Ok(())
    }
}

/// The limits of the N32 listener.
#[derive(Debug)]
struct RateLimiter {
    n32c: Meter,
    n32f: Meter,
}

static LIMITER: RwLock<Option<RateLimiter>> = RwLock::new(None);

/// Limit the N32 listener from now on. Without this there is no limit.
pub fn set_limits(n32c: Limits, n32f: Limits) {
    let now = Instant::now();
    *LIMITER.write().unwrap_or_else(|e| e.into_inner()) = Some(RateLimiter {
        n32c: Meter::new(n32c, now),
        n32f: Meter::new(n32f, now),
    });
}

/// The refused messages, by interface and limit.
static REFUSED: [[AtomicU64; 2]; 2] = [const { [const { AtomicU64::new(0) }; 2] }; 2];

fn refused(interface: Interface, over: Over) -> &'static AtomicU64 {
    &REFUSED[interface as usize][over as usize]
}

/// The peer a request counts for. A name of its certificate that is not known here
/// says nothing: the CA of one peer could issue many certificates with different ones.
fn peer_of(request: &SbiRequest) -> String {
    let names = &request.peer_cert_dns_sans;
    crate::context::sepp_self()
        .read()
        .ok()
        .and_then(|context| context.known_peer_among(names))
        .or_else(|| names.iter().min().cloned())
        .or_else(|| request.peer_addr.map(|addr| addr.ip().to_string()))
        .unwrap_or_default()
}

/// The answer to a message that is over a limit; `None` for one that is not.
pub fn over_limit(request: &SbiRequest) -> Option<SbiResponse> {
    let interface = Interface::of(&request.header.uri);
    let limiter = LIMITER.read().unwrap_or_else(|e| e.into_inner());
    let limiter = limiter.as_ref()?;
    let meter = match interface {
        Interface::N32c => &limiter.n32c,
        Interface::N32f => &limiter.n32f,
    };
    if meter.limits == (Limits { peer: 0, total: 0 }) {
        return None;
    }
    let peer = peer_of(request);
    let over = meter.take(&peer, Instant::now()).err()?;
    refused(interface, over).fetch_add(1, Ordering::Relaxed);
    log_refusal(interface, over, &peer);
    let detail = match over {
        Over::Peer => "Too many messages from this SEPP",
        Over::Total => "Too many messages from all SEPPs",
    };
    // TS 29.500 Table 5.2.7.2-1.
    let answer = send_error(429, "Too Many Requests", detail, Some("NF_CONGESTION_RISK"));
    Some(answer.with_header("Retry-After", "1"))
}

/// Say it at most once a minute: the messages it is about are many.
fn log_refusal(interface: Interface, over: Over, peer: &str) {
    static LAST: Mutex<Option<Instant>> = Mutex::new(None);
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    if last.is_some_and(|at| at.elapsed() < Duration::from_secs(60)) {
        return;
    }
    *last = Some(Instant::now());
    let limit = match over {
        Over::Peer => "the limit of one peer",
        Over::Total => "the limit of all peers together",
    };
    log::warn!(
        "Refusing {} messages with 429: [{}] is over {limit} (counted in \
         sepp_n32_rate_limited_total; the next report in a minute at the earliest)",
        interface.label(),
        crate::prins::logged_fqdn(peer),
    );
}

/// `sepp_n32_rate_limited_total`, for `/metrics`.
pub fn render_metrics(out: &mut String) {
    use nextgcore_metrics::nf;
    let name = "sepp_n32_rate_limited_total";
    let help = "N32 messages refused with 429, by interface and by the limit they were over";
    nf::write_header(out, name, "counter", help);
    for interface in [Interface::N32c, Interface::N32f] {
        for (over, limit) in [(Over::Peer, "peer"), (Over::Total, "total")] {
            let labels = nf::labels(&[("interface", interface.label()), ("limit", limit)]);
            let value = refused(interface, over).load(Ordering::Relaxed);
            out.push_str(&format!("{name}{labels} {value}\n"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meter(peer: u32, total: u32) -> (Meter, Instant) {
        let now = Instant::now();
        (Meter::new(Limits { peer, total }, now), now)
    }

    /// How many of `n` messages of `peer` at `now` get through.
    fn through(m: &Meter, peer: &str, n: usize, now: Instant) -> usize {
        (0..n).filter(|_| m.take(peer, now).is_ok()).count()
    }

    #[test]
    fn a_peer_over_its_limit_does_not_hold_back_another() {
        let (m, now) = meter(10, 0);
        assert_eq!(through(&m, "a", 100, now), 20);
        assert_eq!(m.take("a", now), Err(Over::Peer));
        assert_eq!(through(&m, "b", 100, now), 20);
        // Over ten seconds it gets its rate, however often it asks.
        let mut got = 0;
        for tenth in 1..=100 {
            got += through(&m, "a", 50, now + Duration::from_millis(tenth * 100));
        }
        assert_eq!(got, 100);
        // A quiet time gives two seconds of messages, not more.
        assert_eq!(through(&m, "a", 100, now + Duration::from_secs(1000)), 20);
    }

    #[test]
    fn all_peers_together_have_a_limit_too() {
        let (m, now) = meter(10, 15);
        assert_eq!(through(&m, "a", 100, now), 20);
        assert_eq!(through(&m, "b", 100, now), 10);
        assert_eq!(m.take("c", now), Err(Over::Total));
        // What the total refused did not cost the peer anything.
        assert_eq!(through(&m, "c", 100, now + Duration::from_secs(2)), 20);
    }

    #[test]
    fn zero_is_no_limit_and_time_does_not_go_back() {
        let (m, now) = meter(0, 0);
        assert_eq!(through(&m, "a", 100_000, now), 100_000);
        let (m, now) = meter(1, 0);
        let later = now + Duration::from_secs(5);
        assert_eq!(through(&m, "a", 9, later), 2);
        assert_eq!(through(&m, "a", 9, now), 0);
        assert_eq!(through(&m, "a", 9, later), 0);
    }

    #[test]
    fn the_number_of_peers_is_limited_and_an_idle_one_makes_room() {
        let (m, now) = meter(1, 0);
        for i in 0..MAX_PEERS {
            assert_eq!(
                m.take(&format!("10.0.{}.{}", i / 256, i % 256), now),
                Ok(())
            );
        }
        // Everybody is known and busy: the others share one limit.
        assert_eq!(m.take("x", now), Ok(()));
        assert_eq!(m.take("y", now), Ok(()));
        assert_eq!(m.take("z", now), Err(Over::Peer));
        assert!(m.state.lock().unwrap().peers.len() <= MAX_PEERS + 1);
        // Later they are idle.
        assert_eq!(through(&m, "z", 9, now + Duration::from_secs(9)), 2);
        assert_eq!(m.state.lock().unwrap().peers.len(), 1);
    }

    #[test]
    fn limits_are_read_from_the_command_line() {
        for (text, peer, total) in [
            ("20:200", 20, 200),
            ("5:0", 5, 0),
            ("0:9", 0, 9),
            ("0:0", 0, 0),
        ] {
            let limits: Limits = text.parse().unwrap();
            assert_eq!(limits, Limits { peer, total });
            assert_eq!(limits.to_string(), text);
        }
        for text in [
            "",
            "5",
            ":",
            "5:",
            ":5",
            "-1:5",
            "5:x",
            "1:2:3",
            "10:9",
            "1:4294967296",
        ] {
            assert!(text.parse::<Limits>().is_err(), "{text:?}");
        }
    }

    #[test]
    fn a_path_belongs_to_n32c_or_n32f() {
        for (path, want) in [
            ("/n32c-handshake/v1/exchange-params", Interface::N32c),
            ("/n32f-forward/v1/n32f-process", Interface::N32f),
            ("/nudm-sdm/v2/x", Interface::N32f),
            ("", Interface::N32f),
        ] {
            assert_eq!(Interface::of(path), want, "{path:?}");
        }
    }
}
