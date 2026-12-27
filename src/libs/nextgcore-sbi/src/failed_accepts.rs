//! The log lines of TLS accepts that failed (#3151): a client can cause one with each connection,
//! so each client address gets at most one WARN per minute, with the number left out.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// How often a client address may cause a WARN.
const INTERVAL: Duration = Duration::from_secs(60);

/// The most addresses that are remembered on their own. Those past it share one line per
/// [`INTERVAL`], so neither the memory nor the log grows with the addresses a client uses.
const MAX_ADDRESSES: usize = 1024;

#[derive(Debug)]
struct Warned {
    at: Instant,
    left_out: u64,
}

/// The failed TLS accepts of one listener.
#[derive(Debug, Default)]
pub struct FailedAccepts {
    /// By client address, `None` for all that had no place.
    warned: Mutex<HashMap<Option<IpAddr>, Warned>>,
}

impl FailedAccepts {
    /// Note a failure of `client` at `now`. `Some` when it is to be logged at WARN: whether the
    /// address has an entry of its own, and how many were left out since the last WARN of the
    /// entry.
    fn note(&self, client: IpAddr, now: Instant) -> Option<(bool, u64)> {
        let mut warned = self.warned.lock().unwrap_or_else(PoisonError::into_inner);
        let is_over = |w: &Warned| now.saturating_duration_since(w.at) >= INTERVAL;
        let mut key = Some(client.to_canonical());
        if !warned.contains_key(&key) && warned.len() >= MAX_ADDRESSES {
            // A count that is dropped here is of a client that has been quiet since.
            warned.retain(|address, w| address.is_none() || !is_over(w));
            if warned.len() >= MAX_ADDRESSES {
                key = None;
            }
        }
        let left_out = match warned.get_mut(&key) {
            Some(w) if !is_over(w) => {
                w.left_out += 1;
                return None;
            }
            Some(w) => w.left_out,
            None => 0,
        };
        let entry = Warned {
            at: now,
            left_out: 0,
        };
        let own = key.is_some();
        warned.insert(key, entry);
        Some((own, left_out))
    }

    /// Log that the TLS accept of `peer` on `listener` ("SBI server") failed. A peer that closed
    /// before it finished the handshake (a `tcpSocket` probe on an `https` port) is `debug`
    /// (#1338), and so is a failure whose WARN is left out.
    pub fn log(&self, listener: &str, peer: SocketAddr, err: &io::Error) {
        if err.kind() == io::ErrorKind::UnexpectedEof {
            log::debug!(
                "{listener} TLS accept from {peer}: peer closed before the handshake: {err}"
            );
            return;
        }
        let Some((own, left_out)) = self.note(peer.ip(), Instant::now()) else {
            log::debug!("{listener} TLS accept from {peer} failed: {err}");
            return;
        };
        log::warn!(
            "{listener} TLS accept from {peer} failed: {err}{}",
            left_out_text(own, left_out)
        );
    }
}

/// What a WARN says about those left out before it.
fn left_out_text(own: bool, left_out: u64) -> String {
    let whose = match own {
        true => "this address",
        false => "addresses that are not counted one by one",
    };
    match left_out {
        0 => String::new(),
        n => format!(
            " ({n} more from {whose} since the last such warning, at most one per {}s)",
            INTERVAL.as_secs()
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(n: usize) -> IpAddr {
        std::net::Ipv4Addr::from(0x0A00_0000 + n as u32).into()
    }

    #[test]
    fn many_failures_of_one_address_are_one_line_and_the_next_has_the_count_3151() {
        let accepts = FailedAccepts::default();
        let start = Instant::now();
        assert_eq!(accepts.note(address(1), start), Some((true, 0)));
        for ms in 1..=500 {
            let now = start + Duration::from_millis(ms);
            assert_eq!(accepts.note(address(1), now), None);
        }
        let just_before = start + INTERVAL - Duration::from_millis(1);
        assert_eq!(accepts.note(address(1), just_before), None);
        assert_eq!(
            accepts.note(address(1), start + INTERVAL),
            Some((true, 501))
        );
        // The count starts again, and so does the minute.
        assert_eq!(accepts.note(address(1), just_before + INTERVAL), None);
        let later = start + INTERVAL * 2;
        assert_eq!(accepts.note(address(1), later), Some((true, 1)));
    }

    #[test]
    fn one_address_does_not_silence_another_3151() {
        let accepts = FailedAccepts::default();
        let now = Instant::now();
        assert_eq!(accepts.note(address(1), now), Some((true, 0)));
        assert_eq!(accepts.note(address(2), now), Some((true, 0)));
        // The IPv4 address as a dual-stack listener reports it is the same client.
        assert_eq!(accepts.note("::ffff:10.0.0.1".parse().unwrap(), now), None);
    }

    #[test]
    fn the_addresses_past_the_limit_share_one_line_3151() {
        let accepts = FailedAccepts::default();
        let start = Instant::now();
        for n in 0..MAX_ADDRESSES {
            assert_eq!(accepts.note(address(n), start), Some((true, 0)));
        }
        let now = start + Duration::from_secs(1);
        let new = |n: usize| address(MAX_ADDRESSES + n);
        assert_eq!(accepts.note(new(0), now), Some((false, 0)));
        for n in 1..=3000 {
            assert_eq!(accepts.note(new(n), now), None);
        }
        assert_eq!(accepts.warned.lock().unwrap().len(), MAX_ADDRESSES + 1);
        // The ones that have a place keep it.
        assert_eq!(accepts.note(address(0), now), None);
        // A minute after them there is room again, and only the shared line is still young.
        let now = start + INTERVAL;
        assert_eq!(accepts.note(new(1), now), Some((true, 0)));
        assert_eq!(accepts.warned.lock().unwrap().len(), 2);
    }

    #[test]
    fn the_shared_line_has_its_count_3151() {
        let accepts = FailedAccepts::default();
        let start = Instant::now();
        let late = start + Duration::from_secs(30);
        assert!(accepts.note(address(0), start).is_some());
        for n in 1..MAX_ADDRESSES {
            assert!(accepts.note(address(n), late).is_some());
        }
        let new = |n: usize| address(MAX_ADDRESSES + n);
        let first = start + Duration::from_secs(1);
        assert_eq!(accepts.note(new(0), first), Some((false, 0)));
        assert_eq!(accepts.note(new(1), first), None);
        // The entry of `address(0)` is over and makes room for the shared one only.
        let now = first + INTERVAL;
        assert_eq!(accepts.note(new(2), now), Some((false, 1)));
    }

    #[test]
    fn the_text_says_what_was_left_out_3151() {
        assert_eq!(left_out_text(true, 0), "");
        assert_eq!(
            left_out_text(true, 7),
            " (7 more from this address since the last such warning, at most one per 60s)"
        );
        assert!(left_out_text(false, 7).contains("addresses that are not counted one by one"));
    }
}
