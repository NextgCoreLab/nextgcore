//! Less traffic to an overloaded producer that this SCP selected (TS 29.500 §6.4).
//!
//! A consumer that names its producer holds back requests itself when it sees the
//! producer's answers. One that leaves the selection to the SCP does not know the producer
//! of its next request, so the SCP does it. The share that the producer asked for goes to
//! the next producer, and is not sent when there is none (§6.4.3.5).
//! `NEXTGCORE_SBI_OVERLOAD_SHED` applies as in an NF.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use nextgcore_sbi::constants::custom_header;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::message_priority::{stated_priority, DEFAULT_PRIORITY};
use nextgcore_sbi::overload::{Oci, OverloadRegistry, SendDecision, ShedPolicy};
use nextgcore_sbi::scp::made_by_relay;
use nextgcore_sbi::throttle::{key_of, status_throttle, HeldBack, Outcome};
use nextgcore_sbi::uri_encode::uri_authority;

use crate::proxy::ApiRoot;

/// Why a request is not sent to a producer.
#[derive(Debug)]
pub struct Overloaded {
    pub why: String,
    /// The `Retry-After` of the producer, if it gave one.
    pub retry_after: Option<Duration>,
}

/// A producer as far as its overload is concerned.
#[derive(Clone, Copy)]
pub struct Peer<'a> {
    pub target: &'a ApiRoot,
    /// Its NF sets, by its profile. Empty for one that the consumer named.
    pub sets: &'a [String],
}

/// For one request: the overloaded NF sets that came up, and whether it is held back from
/// them. One decision counts for all members, as the request must not go to another one of
/// the same set instead (§6.4.3.5.1).
pub type SetDecisions = HashMap<String, Option<String>>;

/// What the producers said of their overload.
pub struct ProducerOverload {
    reported: OverloadRegistry,
}

impl ProducerOverload {
    pub fn new(policy: ShedPolicy) -> Self {
        Self {
            reported: OverloadRegistry::with_policy(policy),
        }
    }

    /// Whether `request` is not to be sent to `peer`. The lowest priorities go first.
    pub fn holds_back(
        &self,
        request: &SbiRequest,
        peer: Peer<'_>,
        decided: &mut SetDecisions,
        now: Instant,
    ) -> Option<Overloaded> {
        let target = peer.target;
        let priority = stated_priority(&request.http).unwrap_or(DEFAULT_PRIORITY);
        if let Some(why) = self.reduced(peer, priority, decided, now) {
            return Some(Overloaded {
                why,
                retry_after: None,
            });
        }
        if !self.reported.sheds() {
            return None;
        }
        let reason = status_throttle().held_back(&status_key(request, target), priority, now)?;
        Some(Overloaded {
            why: reason.to_string(),
            retry_after: match reason {
                HeldBack::RetryAfter(left) => Some(left),
                HeldBack::Rejections(_) => None,
            },
        })
    }

    /// Whether a report of `peer` or of its NF set takes this request. The report of the
    /// producer itself is the finer one and comes first (§6.4.3.4.1).
    fn reduced(
        &self,
        peer: Peer<'_>,
        priority: u8,
        decided: &mut SetDecisions,
        now: Instant,
    ) -> Option<String> {
        let held = |set: &String| decided.get(&set_key(set)).cloned().flatten();
        if let Some(why) = peer.sets.iter().find_map(held) {
            return Some(why);
        }
        let draw = |key: &str, who: &str| match self.reported.decide_for(key, false, priority, now)
        {
            SendDecision::Shed(oci) => Some(format!(
                "{who} asked for {}% less traffic",
                oci.reduction_metric
            )),
            _ => None,
        };
        let own = peer.target.authority_key();
        if self.reported.effective_oci(&own, now).is_some() {
            return draw(&own, "it");
        }
        peer.sets.iter().find_map(|set| {
            let key = set_key(set);
            decided
                .entry(key.clone())
                .or_insert_with(|| draw(&key, "its NF set"))
                .clone()
        })
    }

    /// Keep what `answer` of `peer` says of its overload. `None` is no answer in time.
    /// `selected`: this SCP chose the producer, so how it takes the requests counts.
    pub fn note(
        &self,
        request: &SbiRequest,
        peer: Peer<'_>,
        answer: Option<&SbiResponse>,
        selected: bool,
    ) {
        // Another SCP or a SEPP says nothing of the producer behind it.
        if answer.is_some_and(made_by_relay) {
            return;
        }
        let now = Instant::now();
        let target = peer.target;
        let reports = answer.map(|answer| answer.http.get_header_all(custom_header::OCI));
        for report in reports.unwrap_or_default() {
            let key = match set_of(&report) {
                None => target.authority_key(),
                // Which sets a producer speaks for, its profile says, and that is here only
                // for one that this SCP selected.
                Some(set) if peer.sets.iter().any(|own| set_key(own) == set_key(&set)) => {
                    set_key(&set)
                }
                Some(_) if selected => target.authority_key(),
                Some(_) => continue,
            };
            self.reported.record(&key, &[report], now);
        }
        if selected && self.reported.sheds() {
            let priority = stated_priority(&request.http).unwrap_or(DEFAULT_PRIORITY);
            let outcome = answer.map_or(Outcome::TimedOut, Outcome::of);
            status_throttle().note(&status_key(request, target), priority, outcome, now);
        }
    }

    pub fn forget_expired(&self, now: Instant) {
        self.reported.forget_expired(now);
    }
}

/// The NF set that a report is about.
fn set_of(report: &str) -> Option<String> {
    let scope = Oci::parse(report)?.extra;
    let set = scope
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("NF-Set"));
    set.map(|(_, set)| set.trim().to_string())
}

/// Never that of a producer, which has a scheme.
fn set_key(set: &str) -> String {
    format!("set {}", set.to_ascii_lowercase())
}

fn status_key(request: &SbiRequest, target: &ApiRoot) -> String {
    key_of(
        &request.header.uri,
        &uri_authority(&target.host, target.port),
    )
}

#[cfg(test)]
#[path = "overload_tests.rs"]
mod tests;
