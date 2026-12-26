//! Overload control on HTTP status codes (TS 29.500 §6.4.2, #2922).
//!
//! A producer that answers 503 or 429 gets less traffic, also when it sends no
//! `3gpp-Sbi-Oci`. The rule is the adaptive throttling of TS 29.500 Annex A: over a
//! window this NF counts the requests it wanted to send and those the producer
//! accepted, and holds back a part of them as soon as more than half are not
//! accepted. A `Retry-After` keeps new requests away for that long.
//!
//! The counters belong to the process, per producer and service: many NFs build a new
//! client for each call. A producer is counted from its first rejection on and
//! forgotten once a window has none, so a healthy one costs nothing.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::message::{SbiRequest, SbiResponse};
use crate::message_priority::{Traffic, DEFAULT_PRIORITY, MIN_SAMPLE};

/// The K of TS 29.500 Annex A: with 2, requests are held back once the producer
/// accepts less than half of them.
const K: f64 = 2.0;
/// The largest part held back. The rest finds out whether the producer recovered.
const MAX_REDUCTION: f64 = 0.9;
/// The longest a `Retry-After` is honoured for. The NFs that repeat a request after it
/// wait no longer either, and their repeat must not be held back here.
pub const MAX_RETRY_AFTER: Duration = Duration::from_secs(10);
/// The most producers counted at once.
const MAX_PRODUCERS: usize = 1024;

/// How a request that was sent ended, as far as overload is concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Any answer but 503 and 429, and a 503 with the cause of another error.
    Accepted,
    /// 503 or 429, with its `Retry-After`.
    Rejected(Option<Duration>),
    /// Sent and not answered in time.
    TimedOut,
}

impl Outcome {
    /// The outcome an answer stands for.
    ///
    /// A 503 is for overload (TS 29.500 §6.4.2.2). An NF that sends it because another NF
    /// failed it names a cause that is none of congestion and no time to wait. It takes other
    /// requests, so it must not get less of them (#2931).
    pub fn of(response: &SbiResponse) -> Self {
        let of_another_error = || {
            response.http.get_header("Retry-After").is_none()
                && crate::scp::cause(response).is_some_and(|cause| {
                    !matches!(cause.as_str(), "NF_CONGESTION" | "NF_SERVICE_CONGESTION")
                })
        };
        match response.status {
            503 if of_another_error() => Self::Accepted,
            429 | 503 => Self::Rejected(
                response
                    .http
                    .get_header("Retry-After")
                    .and_then(|v| v.trim().parse::<u64>().ok())
                    .map(Duration::from_secs),
            ),
            _ => Self::Accepted,
        }
    }
}

/// Why a request is held back.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum HeldBack {
    /// The producer's `Retry-After` has this long to go.
    RetryAfter(Duration),
    /// The producer rejects too much; this part of the traffic is held back.
    Rejections(f64),
}

impl std::fmt::Display for HeldBack {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RetryAfter(left) => {
                write!(f, "its Retry-After runs for {} ms more", left.as_millis())
            }
            Self::Rejections(part) => write!(
                f,
                "it rejects requests, {:.0}% of the traffic is held back",
                part * 100.0
            ),
        }
    }
}

#[derive(Debug)]
struct Producer {
    traffic: Traffic,
    retry_at: Option<Instant>,
}

impl Producer {
    fn retry_after(&self, now: Instant) -> Option<Duration> {
        self.retry_at
            .map(|at| at.saturating_duration_since(now))
            .filter(|left| !left.is_zero())
    }

    /// The rejection probability of TS 29.500 Annex A.
    fn reduction(&self, now: Instant) -> f64 {
        let (wanted, accepted) = self.traffic.totals(now);
        if wanted < MIN_SAMPLE {
            return 0.0;
        }
        let (wanted, accepted) = (f64::from(wanted), f64::from(accepted));
        ((wanted - K * accepted) / (wanted + 1.0)).clamp(0.0, MAX_REDUCTION)
    }

    /// Whether nothing was rejected, timed out or held back in the window.
    fn healthy(&self, now: Instant) -> bool {
        let (wanted, accepted) = self.traffic.totals(now);
        wanted <= accepted && self.retry_after(now).is_none()
    }
}

/// The producers that reject requests, by [`producer_key`].
#[derive(Debug, Default)]
pub struct StatusThrottle {
    producers: Mutex<HashMap<String, Producer>>,
}

impl StatusThrottle {
    fn producers(&self) -> MutexGuard<'_, HashMap<String, Producer>> {
        self.producers.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether a request of `priority` is held back. A request above the default
    /// priority does not wait for a `Retry-After`: such requests are the last to be
    /// throttled (TS 29.500 §6.4.2.1).
    pub fn held_back(&self, key: &str, priority: u8, now: Instant) -> Option<HeldBack> {
        let mut producers = self.producers();
        let producer = producers.get_mut(key)?;
        let reason = match producer.retry_after(now) {
            Some(left) if priority >= DEFAULT_PRIORITY => HeldBack::RetryAfter(left),
            _ => {
                let reduction = producer.reduction(now);
                let chance = producer.traffic.hold_back(priority, reduction, now);
                if rand::random::<f64>() >= chance {
                    return None;
                }
                HeldBack::Rejections(reduction)
            }
        };
        producer.traffic.wanted(priority, now);
        Some(reason)
    }

    /// Count a request that was sent.
    pub fn note(&self, key: &str, priority: u8, outcome: Outcome, now: Instant) {
        let mut producers = self.producers();
        if outcome == Outcome::Accepted {
            let Some(producer) = producers.get_mut(key) else {
                return;
            };
            producer.traffic.wanted(priority, now);
            producer.traffic.accepted(now);
            if producer.healthy(now) {
                producers.remove(key);
            }
            return;
        }
        if !producers.contains_key(key) && producers.len() >= MAX_PRODUCERS {
            producers.retain(|_, p| !p.healthy(now));
            if producers.len() >= MAX_PRODUCERS {
                return;
            }
        }
        let producer = producers
            .entry(key.to_string())
            .or_insert_with(|| Producer {
                traffic: Traffic::new(now),
                retry_at: None,
            });
        producer.traffic.wanted(priority, now);
        if let Outcome::Rejected(Some(wait)) = outcome {
            let at = now + wait.min(MAX_RETRY_AFTER);
            producer.retry_at = Some(producer.retry_at.map_or(at, |old| old.max(at)));
        }
    }

    /// Whether traffic to `host:port` is being reduced, for any service, so that
    /// another producer is the better choice.
    pub fn reduces(&self, host: &str, port: u16, now: Instant) -> bool {
        let prefix = format!("{host}:{port} ");
        self.producers().iter().any(|(key, p)| {
            key.starts_with(&prefix) && (p.retry_after(now).is_some() || p.reduction(now) > 0.0)
        })
    }
}

/// This process's counters.
pub fn status_throttle() -> &'static StatusThrottle {
    static THROTTLE: LazyLock<StatusThrottle> = LazyLock::new(StatusThrottle::default);
    &THROTTLE
}

/// The producer and service a request to `host:port` is counted for. Through an SCP
/// the producer is the one `3gpp-Sbi-Target-apiRoot` names, if any. A path that is no
/// known API, such as a callback, counts as "other": it can hold a token.
pub fn producer_key(request: &SbiRequest, host: &str, port: u16) -> String {
    let named = request
        .http
        .get_header(crate::constants::custom_header::TARGET_APIROOT)
        .and_then(|root| root.split_once("://"))
        .map(|(_, rest)| rest.trim_end_matches('/').to_ascii_lowercase());
    let authority = named.unwrap_or_else(|| format!("{host}:{port}"));
    key_of(&request.header.uri, &authority)
}

/// The producer at `authority` and the service of `uri`.
pub fn key_of(uri: &str, authority: &str) -> String {
    let path = match uri.split_once("://") {
        Some((_, rest)) => rest.split_once('/').map_or("", |(_, p)| p),
        None => uri.trim_start_matches('/'),
    };
    let name = path.split(['/', '?']).next().unwrap_or("");
    let service = match crate::types::SbiServiceType::from_name(name) {
        Some(_) => name,
        None => "other",
    };
    format!("{authority} {service}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message_priority::WINDOW;

    const P: u8 = DEFAULT_PRIORITY;

    fn rejected(wait: Option<u64>) -> Outcome {
        Outcome::Rejected(wait.map(Duration::from_secs))
    }

    /// #2931: what the cause of a 503 says.
    #[test]
    fn a_503_for_another_error_is_no_overload_2931() {
        let of = |cause: Option<&str>, wait: Option<&str>| {
            let mut answer = SbiResponse::with_status(503);
            if let Some(cause) = cause {
                let problem = serde_json::json!({ "status": 503, "cause": cause });
                answer = answer.with_json_body(&problem).unwrap();
            }
            if let Some(wait) = wait {
                answer = answer.with_header("Retry-After", wait);
            }
            Outcome::of(&answer)
        };
        assert_eq!(of(Some("SERVICE_UNAVAILABLE"), None), Outcome::Accepted);
        assert_eq!(of(Some("NF_CONGESTION"), None), rejected(None));
        assert_eq!(of(Some("NF_SERVICE_CONGESTION"), None), rejected(None));
        assert_eq!(of(None, None), rejected(None));
        // It says itself that it is not to be asked.
        assert_eq!(
            of(Some("SERVICE_UNAVAILABLE"), Some("3")),
            rejected(Some(3))
        );
        let unavailable = crate::server::send_service_unavailable("UDR unavailable");
        assert_eq!(Outcome::of(&unavailable), Outcome::Accepted);
    }

    /// `n` requests from `from` on, 10 ms apart, to a producer that accepts them or
    /// not. Returns how many were sent, and the time after the last.
    fn drive(t: &StatusThrottle, n: u32, accepts: bool, from: Instant) -> (u32, Instant) {
        let mut now = from;
        let mut sent = 0;
        for _ in 0..n {
            if t.held_back("p", P, now).is_none() {
                sent += 1;
                let outcome = if accepts {
                    Outcome::Accepted
                } else {
                    rejected(None)
                };
                t.note("p", P, outcome, now);
            }
            now += Duration::from_millis(10);
        }
        (sent, now)
    }

    #[test]
    fn the_rate_falls_under_503_and_rises_after_the_recovery() {
        let t = StatusThrottle::default();
        let (sent, now) = drive(&t, 1000, false, Instant::now());
        assert!((50..300).contains(&sent), "sent {sent} of 1000");
        // The producer accepts again. All of it goes within a few windows.
        let (_, now) = drive(&t, 6000, true, now);
        let (sent, _) = drive(&t, 1000, true, now);
        assert_eq!(sent, 1000);
        assert!(t.producers().is_empty(), "a healthy producer is forgotten");
    }

    #[test]
    fn a_single_503_blocks_nothing() {
        let t = StatusThrottle::default();
        let now = Instant::now();
        t.note("p", P, rejected(None), now);
        for _ in 0..200 {
            assert_eq!(t.held_back("p", P, now), None);
            t.note("p", P, Outcome::Accepted, now);
        }
        // Nor does one service's overload touch another.
        assert_eq!(t.held_back("q", P, now), None);
    }

    #[test]
    fn requests_without_an_answer_count_as_rejected() {
        let t = StatusThrottle::default();
        let now = Instant::now();
        for _ in 0..100 {
            t.note("p", P, Outcome::TimedOut, now);
        }
        assert_eq!(t.producers()["p"].reduction(now), MAX_REDUCTION);
    }

    #[test]
    fn retry_after_keeps_ordinary_requests_away_for_that_long() {
        let t = StatusThrottle::default();
        let now = Instant::now();
        t.note("a:1 s", P, rejected(Some(2)), now);
        let at = |ms| now + Duration::from_millis(ms);
        assert!(matches!(
            t.held_back("a:1 s", P, at(1999)),
            Some(HeldBack::RetryAfter(_))
        ));
        assert_eq!(t.held_back("a:1 s", 8, at(1999)), None);
        assert_eq!(t.held_back("a:1 s", P, at(2000)), None);
        assert!(t.reduces("a", 1, at(1999)));
        assert!(!t.reduces("a", 1, at(2000)));
        assert!(!t.reduces("a", 11, at(0)));
        // A shorter one does not cut a longer one, and a huge one is limited.
        t.note("b", P, rejected(Some(5)), now);
        t.note("b", P, rejected(Some(1)), now);
        assert!(t.held_back("b", P, at(4999)).is_some());
        t.note("b", P, rejected(Some(u64::MAX)), now);
        assert_eq!(t.held_back("b", P, now + MAX_RETRY_AFTER), None);
    }

    #[test]
    fn priority_requests_are_held_back_last() {
        let t = StatusThrottle::default();
        let now = Instant::now();
        for i in 0..100 {
            let priority = if i % 5 == 0 { 8 } else { P };
            // 35 of 100 accepted: 30 % less traffic is wanted.
            let outcome = if i < 35 {
                Outcome::Accepted
            } else {
                rejected(None)
            };
            t.note("p", priority, outcome, now);
        }
        // The first 35 came before the first rejection and were not counted.
        for _ in 0..35 {
            t.note("p", P, Outcome::Accepted, now);
        }
        let mut ordinary = 0;
        for _ in 0..50 {
            assert_eq!(t.held_back("p", 8, now), None);
            ordinary += u32::from(t.held_back("p", P, now).is_some());
        }
        assert!(ordinary > 5, "{ordinary}");
    }

    #[test]
    fn the_number_of_producers_is_limited() {
        let t = StatusThrottle::default();
        let now = Instant::now();
        for i in 0..MAX_PRODUCERS + 10 {
            t.note(&format!("p{i}"), P, rejected(None), now);
        }
        assert_eq!(t.producers().len(), MAX_PRODUCERS);
        t.note("late", P, rejected(None), now + WINDOW);
        assert_eq!(t.producers().len(), 1);
    }

    #[test]
    fn an_answer_is_read_for_its_status_and_retry_after() {
        let of = |status, wait: Option<&str>| {
            let r = SbiResponse::with_status(status);
            Outcome::of(&match wait {
                Some(w) => r.with_header("retry-after", w),
                None => r,
            })
        };
        assert_eq!(of(503, None), rejected(None));
        assert_eq!(of(429, Some("7")), rejected(Some(7)));
        assert_eq!(of(503, Some("soon")), rejected(None));
        assert_eq!(of(503, Some("-1")), rejected(None));
        for status in [200, 204, 404, 500, 504] {
            assert_eq!(of(status, Some("7")), Outcome::Accepted, "{status}");
        }
    }

    #[test]
    fn a_request_counts_for_its_producer_and_service() {
        let key = |uri: &str| producer_key(&SbiRequest::get(uri), "10.0.0.1", 80);
        assert_eq!(key("/nudm-sdm/v2/x"), "10.0.0.1:80 nudm-sdm");
        assert_eq!(key("http://h:1/nudm-uecm/v1/x"), "10.0.0.1:80 nudm-uecm");
        for other in ["/cb/secret", "", "/", "http://h:1"] {
            assert_eq!(key(other), "10.0.0.1:80 other", "{other:?}");
        }
        let via_scp = SbiRequest::get("/nudm-sdm/v2/x")
            .with_header("3gpp-Sbi-Target-apiRoot", "http://UDM.example:81");
        assert_eq!(producer_key(&via_scp, "scp", 80), "udm.example:81 nudm-sdm");
    }
}
