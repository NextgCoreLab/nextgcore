//! The log line for a refused access token request (#2620).
//!
//! Every value in the line except the error code comes from the request, and the
//! token endpoint answers clients it has not authenticated (TS 33.501 §13.4.1.1).
//! So each value is escaped to printable ASCII and bounded, the line says whether
//! the NF instance ID was proven, a value that looks like a token is withheld, and
//! the number of lines per window is bounded: see [`TokenRefusalLog`].

use std::collections::HashSet;
use std::fmt::Write as _;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// How long a refusal of the same client with the same error stays unlogged.
pub const WINDOW: Duration = Duration::from_secs(60);
/// Lines per [`WINDOW`] for clients whose instance ID is only claimed. An
/// unauthenticated client can claim a new ID in every request.
pub const UNVERIFIED_LINES_PER_WINDOW: usize = 20;
/// Lines per [`WINDOW`] for clients whose instance ID was verified.
pub const VERIFIED_LINES_PER_WINDOW: usize = 200;

/// The longest rendered instance ID or target instance ID.
const MAX_ID: usize = 64;
/// The longest rendered NF type.
const MAX_NF_TYPE: usize = 32;
/// The longest rendered scope.
const MAX_SCOPE: usize = 256;

/// How the NF instance ID of the request was established.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum InstanceIdProof {
    /// Nothing proved it: no evidence, or evidence that did not validate.
    #[default]
    Claimed,
    /// The client's TLS certificate names it.
    Certificate,
    /// The signature of the client credentials assertion was verified.
    Assertion,
}

impl InstanceIdProof {
    fn describe(self) -> &'static str {
        match self {
            Self::Claimed => "claimed, not verified",
            Self::Certificate => "verified by its certificate",
            Self::Assertion => "verified by its client credentials assertion",
        }
    }
}

/// What a refused request asked for. The assertion is deliberately not here.
#[derive(Debug, Clone, Copy)]
pub struct RefusedRequest<'a> {
    /// The RFC 6749 §5.2 error code answered.
    pub error: &'static str,
    pub nf_instance_id: &'a str,
    pub proof: InstanceIdProof,
    pub nf_type: &'a str,
    pub target_nf_type: &'a str,
    pub target_nf_instance_id: &'a str,
    pub scope: &'a str,
    /// The check that the times of its client credentials assertion failed, in
    /// fixed words that quote nothing of the assertion.
    pub assertion_fault: Option<&'static str>,
    /// The setting of this NRF without which it cannot serve the request.
    pub missing_setting: Option<&'static str>,
}

/// `value` quoted, in printable ASCII, at most `max` characters between the quotes.
fn quoted(value: &str, max: usize) -> String {
    // Every JWT header and claims part is a JSON object, `{"…`, and starts so in
    // base64url. A client can put its assertion or a token in the wrong field.
    if value.contains("eyJ") {
        return "<withheld: looks like a token>".to_string();
    }
    let mut out = String::from("\"");
    let mut used = 0;
    for (at, c) in value.char_indices() {
        let escaped = c.escape_default();
        if used + escaped.len() > max {
            let _ = write!(out, "\"...({} more bytes)", value.len() - at);
            return out;
        }
        used += escaped.len();
        out.extend(escaped);
    }
    out.push('"');
    out
}

impl RefusedRequest<'_> {
    fn render(&self) -> String {
        let mut line = format!(
            "Access token refused ({}): nfInstanceId {} ({}); the request claims nfType {}, target {}",
            self.error,
            quoted(self.nf_instance_id, MAX_ID),
            self.proof.describe(),
            quoted(self.nf_type, MAX_NF_TYPE),
            quoted(self.target_nf_type, MAX_NF_TYPE),
        );
        if !self.target_nf_instance_id.is_empty() {
            let _ = write!(
                line,
                " instance {}",
                quoted(self.target_nf_instance_id, MAX_ID)
            );
        }
        let _ = write!(line, ", scope {}", quoted(self.scope, MAX_SCOPE));
        if let Some(fault) = self.assertion_fault {
            let _ = write!(line, "; its assertion: {fault}");
        }
        if let Some(setting) = self.missing_setting {
            let _ = write!(line, "; not set: {setting}");
        }
        line
    }
}

/// The lines of one class of clients in the current window.
#[derive(Debug, Default)]
struct Budget {
    since: Option<Instant>,
    /// The (error, rendered instance ID) pairs logged in this window. It grows only
    /// when a line is logged, so the line limit bounds it too.
    logged: HashSet<(&'static str, String)>,
    unlogged: u64,
}

impl Budget {
    /// `Some(n)` when this refusal is to be logged, `n` being the refusals of this
    /// class that were not logged since the last window began.
    fn admit(
        &mut self,
        now: Instant,
        limit: usize,
        error: &'static str,
        id: String,
    ) -> Option<u64> {
        let mut unlogged = 0;
        if self
            .since
            .is_none_or(|t| now.saturating_duration_since(t) >= WINDOW)
        {
            self.since = Some(now);
            self.logged.clear();
            unlogged = std::mem::take(&mut self.unlogged);
        }
        if self.logged.len() >= limit || !self.logged.insert((error, id)) {
            self.unlogged += 1;
            return None;
        }
        Some(unlogged)
    }
}

/// Decides which refusals are logged.
///
/// A client that retries with the same result is logged once per [`WINDOW`].
/// Clients with a verified and with a claimed instance ID have separate line
/// limits, so requests with made-up IDs cannot keep the refusal of a verified
/// client out of the log. `nrf_access_tokens_total{result="denied"}` still counts
/// every refusal.
#[derive(Debug, Default)]
pub struct TokenRefusalLog {
    verified: Mutex<Budget>,
    unverified: Mutex<Budget>,
}

impl TokenRefusalLog {
    /// The line to log for `refused`, or `None` to stay quiet.
    pub fn note(&self, refused: &RefusedRequest<'_>, now: Instant) -> Option<String> {
        let (budget, limit, class) = if refused.proof == InstanceIdProof::Claimed {
            (&self.unverified, UNVERIFIED_LINES_PER_WINDOW, "unverified")
        } else {
            (&self.verified, VERIFIED_LINES_PER_WINDOW, "verified")
        };
        let unlogged = budget
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .admit(
                now,
                limit,
                refused.error,
                quoted(refused.nf_instance_id, MAX_ID),
            )?;
        let mut line = refused.render();
        if unlogged > 0 {
            let _ = write!(
                line,
                " [{unlogged} earlier refusals of {class} clients not logged]"
            );
        }
        Some(line)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused<'a>(id: &'a str, proof: InstanceIdProof) -> RefusedRequest<'a> {
        RefusedRequest {
            error: "unauthorized_client",
            nf_instance_id: id,
            proof,
            nf_type: "AF",
            target_nf_type: "NWDAF",
            target_nf_instance_id: "",
            scope: "nnwdaf-analyticsinfo",
            assertion_fault: None,
            missing_setting: None,
        }
    }

    #[test]
    fn the_line_names_the_client_the_request_and_the_error() {
        let log = TokenRefusalLog::default();
        assert_eq!(
            log.note(&refused("id-b", InstanceIdProof::Assertion), Instant::now())
                .unwrap(),
            "Access token refused (unauthorized_client): nfInstanceId \"id-b\" (verified by its \
             client credentials assertion); the request claims nfType \"AF\", target \"NWDAF\", \
             scope \"nnwdaf-analyticsinfo\""
        );
    }

    #[test]
    fn an_unproven_instance_id_is_marked_as_claimed() {
        for (proof, words) in [
            (InstanceIdProof::Claimed, "(claimed, not verified)"),
            (
                InstanceIdProof::Certificate,
                "(verified by its certificate)",
            ),
        ] {
            let line = refused("id-b", proof).render();
            assert!(line.contains(words), "{line}");
        }
    }

    #[test]
    fn control_and_direction_characters_cannot_reach_the_log() {
        let hostile = "a\r\nINFO Issued access token\u{1b}[2K\u{202e}\u{7f}\"";
        let r = RefusedRequest {
            nf_instance_id: hostile,
            nf_type: hostile,
            target_nf_type: hostile,
            target_nf_instance_id: hostile,
            scope: hostile,
            ..refused("", InstanceIdProof::Claimed)
        };
        let line = r.render();
        assert!(
            line.chars().all(|c| c == ' ' || c.is_ascii_graphic()),
            "{line:?}"
        );
        // The value cannot close its own quotes either.
        assert!(line.contains(r#"\u{7f}\""#), "{line}");
    }

    #[test]
    fn every_value_is_bounded_after_escaping() {
        for filler in ["x", "\u{1b}", "\u{10ffff}"] {
            let long = filler.repeat(100_000);
            let r = RefusedRequest {
                nf_instance_id: &long,
                nf_type: &long,
                target_nf_type: &long,
                target_nf_instance_id: &long,
                scope: &long,
                ..refused("", InstanceIdProof::Claimed)
            };
            let line = r.render();
            assert!(line.len() < 800, "{} characters", line.len());
            assert!(line.contains("more bytes)"), "{line}");
        }
        assert_eq!(quoted(&"x".repeat(64), 64).len(), 66);
        assert_eq!(
            quoted(&"x".repeat(65), 64),
            format!("\"{}\"...(1 more bytes)", "x".repeat(64))
        );
    }

    #[test]
    fn a_token_in_the_wrong_field_is_withheld() {
        for value in [
            "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln",
            "Bearer eyJhbGc",
        ] {
            let r = RefusedRequest {
                nf_instance_id: value,
                nf_type: value,
                target_nf_type: value,
                target_nf_instance_id: value,
                scope: value,
                ..refused("", InstanceIdProof::Claimed)
            };
            let line = r.render();
            assert!(!line.contains("eyJ") && !line.contains("c2ln"), "{line}");
        }
    }

    #[test]
    fn a_retrying_client_is_logged_once_per_window() {
        let log = TokenRefusalLog::default();
        let t0 = Instant::now();
        let b = refused("id-b", InstanceIdProof::Assertion);
        assert!(log.note(&b, t0).is_some());
        for s in 1..60 {
            assert_eq!(log.note(&b, t0 + Duration::from_secs(s)), None);
        }
        let line = log.note(&b, t0 + WINDOW).expect("a new window");
        assert!(
            line.ends_with("[59 earlier refusals of verified clients not logged]"),
            "{line}"
        );
        // Another client and another error are news of their own.
        let other = refused("id-c", InstanceIdProof::Assertion);
        assert!(log.note(&other, t0 + WINDOW).is_some());
        let error = RefusedRequest {
            error: "invalid_scope",
            ..b
        };
        assert!(log.note(&error, t0 + WINDOW).is_some());
    }

    #[test]
    fn made_up_ids_are_limited_and_cannot_hide_a_verified_client() {
        let log = TokenRefusalLog::default();
        let t0 = Instant::now();
        let flood = |at| {
            (0..10_000)
                .filter(|n| {
                    log.note(&refused(&format!("id-{n}"), InstanceIdProof::Claimed), at)
                        .is_some()
                })
                .count()
        };
        assert_eq!(flood(t0), UNVERIFIED_LINES_PER_WINDOW);
        assert_eq!(
            log.unverified.lock().unwrap().logged.len(),
            UNVERIFIED_LINES_PER_WINDOW,
            "the table is bounded by the lines"
        );
        assert!(log
            .note(&refused("id-b", InstanceIdProof::Assertion), t0)
            .is_some());
        assert_eq!(flood(t0 + WINDOW), UNVERIFIED_LINES_PER_WINDOW);
    }
}
