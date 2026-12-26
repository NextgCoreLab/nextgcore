//! Less traffic to an overloaded producer that this SCP selected (TS 29.500 §6.4).
//!
//! A consumer that names its producer holds back requests itself when it sees the
//! producer's answers. One that leaves the selection to the SCP does not know the producer
//! of its next request, so the SCP does it: another producer comes first, and without one a
//! part of the requests is not sent. `NEXTGCORE_SBI_OVERLOAD_SHED` applies as in an NF.

use std::time::{Duration, Instant};

use nextgcore_sbi::constants::custom_header;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::message_priority::{stated_priority, DEFAULT_PRIORITY};
use nextgcore_sbi::overload::{OverloadRegistry, SendDecision, ShedPolicy};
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

    /// Whether `target` asks for less traffic, so that another producer is the better one.
    pub fn is_reported_by(&self, target: &ApiRoot, now: Instant) -> bool {
        let oci = self.reported.effective_oci(&target.authority_key(), now);
        oci.is_some_and(|oci| oci.reduction_metric > 0)
            || (self.reported.sheds() && status_throttle().reduces(&target.host, target.port, now))
    }

    /// Whether `request` is not to be sent to `target`. The lowest priorities go first.
    pub fn holds_back(
        &self,
        request: &SbiRequest,
        target: &ApiRoot,
        now: Instant,
    ) -> Option<Overloaded> {
        let priority = stated_priority(&request.http).unwrap_or(DEFAULT_PRIORITY);
        let key = target.authority_key();
        if let SendDecision::Shed(oci) = self.reported.decide_for(&key, false, priority, now) {
            let why = format!("it asked for {}% less traffic", oci.reduction_metric);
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

    /// Keep what `answer` of `target` says of its overload. `None` is no answer in time.
    /// `selected`: this SCP chose the producer, so how it takes the requests counts.
    pub fn note(
        &self,
        request: &SbiRequest,
        target: &ApiRoot,
        answer: Option<&SbiResponse>,
        selected: bool,
    ) {
        // Another SCP or a SEPP says nothing of the producer behind it.
        if answer.is_some_and(made_by_relay) {
            return;
        }
        let now = Instant::now();
        let reports = answer.map(|answer| answer.http.get_header_all(custom_header::OCI));
        if let Some(reports) = reports.filter(|reports| !reports.is_empty()) {
            self.reported.record(&target.authority_key(), &reports, now);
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

fn status_key(request: &SbiRequest, target: &ApiRoot) -> String {
    key_of(
        &request.header.uri,
        &uri_authority(&target.host, target.port),
    )
}

#[cfg(test)]
#[path = "overload_tests.rs"]
mod tests;
