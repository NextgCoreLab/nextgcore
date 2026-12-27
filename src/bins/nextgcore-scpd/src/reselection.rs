//! What a consumer and the SCP say to each other about sending a request again: the
//! headers `3gpp-Sbi-Retry-Info` and `3gpp-Sbi-Response-Info` (TS 29.500 §5.2.3.3.13,
//! §5.2.3.3.8, §6.10.8.1).

use nextgcore_sbi::constants::custom_header;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};

const RETRY_INFO: &str = "3gpp-Sbi-Retry-Info";
const RETRANSMITTED: &str = "request-retransmitted";

/// Whether the consumer wants the request to be sent once only.
pub fn no_retries(request: &SbiRequest) -> bool {
    request
        .http
        .get_header(RETRY_INFO)
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("no-retries"))
}

/// Whether the parameter `name` of the `3gpp-Sbi-Response-Info` is true.
pub fn response_info_says(response: &SbiResponse, name: &str) -> bool {
    response
        .http
        .get_header(custom_header::RESPONSE_INFO)
        .is_some_and(|info| {
            info.split([';', ',']).any(|parameter| {
                parameter.split_once('=').is_some_and(|(n, value)| {
                    n.trim().eq_ignore_ascii_case(name) && value.trim().eq_ignore_ascii_case("true")
                })
            })
        })
}

/// A producer that the request was sent to, whether it got there or not.
struct Attempt {
    nf_instance_id: Option<String>,
    /// For `3gpp-Sbi-Producer-Id`. `None` when the consumer named the target.
    producer_id: Option<String>,
}

/// The producers that one request was sent to, one after the other.
#[derive(Default)]
pub struct Attempts {
    sent: Vec<Attempt>,
    /// The producer that the request was held back from and that the answer is about, for
    /// `3gpp-Sbi-Producer-Id`.
    held_back: Option<String>,
}

impl Attempts {
    pub fn is_empty(&self) -> bool {
        self.sent.is_empty()
    }

    /// The request went to the target that the consumer named.
    pub fn note_named(&mut self) {
        self.sent.push(Attempt {
            nf_instance_id: None,
            producer_id: None,
        });
    }

    /// The request went to a producer that the SCP selected.
    pub fn note(&mut self, nf_instance_id: &str, producer_id: Option<&str>) {
        self.sent.push(Attempt {
            nf_instance_id: Some(nf_instance_id.to_string()).filter(|id| !id.is_empty()),
            producer_id: producer_id.map(str::to_string),
        });
    }

    /// The SCP selected a producer and did not send it the request: it is overloaded, or could
    /// not be reached just before.
    pub fn note_held_back(&mut self, producer_id: Option<String>) {
        self.held_back = producer_id;
    }

    /// Tell the consumer in an error which producers had the request. With `no_retries` it
    /// is the one of `3gpp-Sbi-Producer-Id` (§6.10.3.4), or else the one that the request was
    /// held back from, and after several ones
    /// `3gpp-Sbi-Response-Info` has them. What an SCP behind this one says of that stays.
    pub fn tell(&self, response: &mut SbiResponse, no_retries: bool) {
        if response.status < 400 {
            return;
        }
        let headers = &mut response.http;
        let selected = match self.sent.last() {
            Some(attempt) => attempt.producer_id.as_ref(),
            None => self.held_back.as_ref(),
        };
        if let Some(id) = selected {
            if no_retries && headers.get_header(custom_header::PRODUCER_ID).is_none() {
                headers.set_header(custom_header::PRODUCER_ID, id.clone());
            }
        }
        if self.sent.len() < 2 || response_info_says(response, RETRANSMITTED) {
            return;
        }
        let received = response.http.get_header(custom_header::RESPONSE_INFO);
        let kept = received.into_iter().flat_map(|info| info.split(';'));
        let mut info: Vec<String> = kept
            .map(|parameter| parameter.trim().to_string())
            .filter(|parameter| {
                let name = parameter.split('=').next().unwrap_or_default().trim();
                !name.is_empty() && !name.eq_ignore_ascii_case(RETRANSMITTED)
            })
            .collect();
        info.push(format!("{RETRANSMITTED}=true"));
        let tried = self.sent.iter().filter_map(|a| a.nf_instance_id.as_ref());
        info.extend(tried.map(|id| format!("nfinst={id}")));
        response
            .http
            .set_header(custom_header::RESPONSE_INFO, info.join("; "));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn error(info: Option<&str>) -> SbiResponse {
        let mut response = SbiResponse::with_status(504);
        if let Some(info) = info {
            response.http.set_header("3gpp-sbi-response-info", info);
        }
        response
    }

    #[test]
    fn retry_info_has_one_value_3078() {
        for (value, expected) in [
            (Some("no-retries"), true),
            (Some(" No-Retries "), true),
            (Some("retries"), false),
            (Some(""), false),
            (None, false),
        ] {
            let mut request = SbiRequest::get("/x");
            if let Some(value) = value {
                request.http.set_header("3gpp-sbi-retry-info", value);
            }
            assert_eq!(no_retries(&request), expected, "{value:?}");
        }
    }

    #[test]
    fn response_info_names_the_producers_tried_3078() {
        let mut attempts = Attempts::default();
        attempts.note("a", Some("nfinst=a; nfset=s"));
        let info = |attempts: &Attempts, received| {
            let mut response = error(received);
            attempts.tell(&mut response, false);
            assert!(response.http.get_header("3gpp-Sbi-Producer-Id").is_none());
            response.http.get_header("3gpp-Sbi-Response-Info").cloned()
        };
        // One is no retransmission.
        assert_eq!(info(&attempts, None), None);
        assert_eq!(
            info(&attempts, Some("no-retry=true")).as_deref(),
            Some("no-retry=true")
        );
        attempts.note_named();
        attempts.note("", None);
        attempts.note("b", Some("nfinst=b"));
        for (received, expected) in [
            (None, "request-retransmitted=true; nfinst=a; nfinst=b"),
            (
                Some("context-transferred=false;request-retransmitted=false;"),
                "context-transferred=false; request-retransmitted=true; nfinst=a; nfinst=b",
            ),
            // Of an SCP behind this one.
            (
                Some("Request-Retransmitted=true; nfinst=c"),
                "Request-Retransmitted=true; nfinst=c",
            ),
        ] {
            assert_eq!(info(&attempts, received).as_deref(), Some(expected));
        }
    }

    #[test]
    fn only_an_error_without_retries_names_the_producer_3078() {
        let mut attempts = Attempts::default();
        attempts.note("a", Some("nfinst=a; nfset=s"));
        let named = |status, no_retries, received: Option<&str>| {
            let mut response = SbiResponse::with_status(status);
            if let Some(id) = received {
                response.http.set_header("3gpp-sbi-producer-id", id);
            }
            attempts.tell(&mut response, no_retries);
            response.http.get_header("3gpp-Sbi-Producer-Id").cloned()
        };
        assert_eq!(named(504, true, None).as_deref(), Some("nfinst=a; nfset=s"));
        assert_eq!(
            named(400, true, Some("nfinst=x")).as_deref(),
            Some("nfinst=x")
        );
        assert_eq!(named(504, false, None), None);
        assert_eq!(named(307, true, None), None);
    }

    /// #3647: no attempt, but the consumer can know which producer it was.
    #[test]
    fn the_producer_that_got_nothing_is_named_3647() {
        let mut attempts = Attempts::default();
        attempts.note_held_back(Some("nfinst=held".to_string()));
        assert!(attempts.is_empty());
        let named = |attempts: &Attempts, no_retries| {
            let mut response = SbiResponse::with_status(503);
            attempts.tell(&mut response, no_retries);
            assert!(response.http.get_header("3gpp-Sbi-Response-Info").is_none());
            response.http.get_header("3gpp-Sbi-Producer-Id").cloned()
        };
        assert_eq!(named(&attempts, true).as_deref(), Some("nfinst=held"));
        assert_eq!(named(&attempts, false), None);
        attempts.note("a", Some("nfinst=a"));
        assert_eq!(named(&attempts, true).as_deref(), Some("nfinst=a"));
    }
}
