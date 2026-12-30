//! SBI Error Types
//!
//! Error types for the SBI library

use thiserror::Error;

/// SBI Error type
#[derive(Error, Debug)]
pub enum SbiError {
    /// The connection could not be set up, so **no part of the request was sent**:
    /// connect refused or timed out, DNS failure, the HTTP/2 or QUIC handshake
    /// failed, or a dead pooled connection could not be redialled.
    ///
    /// A client raises this only before the request is handed to the peer. The
    /// resend paths rely on that ([`Self::is_undelivered`]): a request that failed
    /// this way may be sent to another producer even when it is not idempotent
    /// (TS 29.500 §5.2.8). A failure after the request was handed over
    /// is [`Self::SentButFailed`], [`Self::HyperError`] or [`Self::Timeout`].
    #[error("HTTP/2 connection error: {0}")]
    ConnectionError(String),

    /// The peer did not prove to be the NF instance that the request is for
    /// ([`crate::client::SbiClient::with_expected_peer`]), so **no part of the request was
    /// sent**. It is not for another producer either.
    #[error("not sent, the peer is not the expected one: {0}")]
    UnexpectedPeer(String),

    /// No SCP of this NF could be connected to, so the request was not sent. It says
    /// nothing of the producer.
    #[error("no connection to an SCP: {0}")]
    ScpUnreachable(String),

    /// The SCP does not reach the producer: 504 `TARGET_NF_NOT_REACHABLE` (TS 29.500
    /// §6.10.8.2). Nothing there says that no part of the request got to the producer, so
    /// another one gets it only when its method is idempotent ([`Self::may_go_elsewhere`]).
    #[error("the SCP does not reach the producer: {0}")]
    TargetNotReached(String),

    /// The SCP that was to find a producer found none: 400 `NF_DISCOVERY_FAILURE` (TS 29.500
    /// §6.10.3.2). It is what an empty result of a discovery of this NF is, and says nothing
    /// of a resource.
    #[error("no producer: {0}")]
    NoProducer(String),

    /// The request was handed to the peer and the exchange then failed: the
    /// stream or connection was reset, or the response was cut off. The peer may
    /// have processed the request, so it is not resent to another producer, and it
    /// is retried only when its method is idempotent ([`Self::is_retryable_for`]).
    #[error("request sent, then failed: {0}")]
    SentButFailed(String),

    /// Request timeout
    #[error("Request timeout")]
    Timeout,

    /// Invalid URI
    #[error("Invalid URI: {0}")]
    InvalidUri(String),

    /// Invalid method
    #[error("Invalid HTTP method: {0}")]
    InvalidMethod(String),

    /// Serialization error
    #[error("Serialization error: {0}")]
    SerializationError(#[from] serde_json::Error),

    /// HTTP error with status code
    #[error("HTTP error: {status} - {message}")]
    HttpError { status: u16, message: String },

    /// Server error
    #[error("Server error: {0}")]
    ServerError(String),

    /// Client error
    #[error("Client error: {0}")]
    ClientError(String),

    /// TLS/SSL error
    #[error("TLS error: {0}")]
    TlsError(String),

    /// IO error
    #[error("IO error: {0}")]
    IoError(#[from] std::io::Error),

    /// Hyper error
    #[error("Hyper error: {0}")]
    HyperError(String),

    /// Invalid response
    #[error("Invalid response: {0}")]
    InvalidResponse(String),

    /// Service unavailable
    #[error("Service unavailable: {0}")]
    ServiceUnavailable(String),

    /// Discovery failed
    #[error("NF discovery failed: {0}")]
    DiscoveryFailed(String),

    /// Authentication failed
    #[error("Authentication failed: {0}")]
    AuthenticationFailed(String),

    /// Authorization failed
    #[error("Authorization failed: {0}")]
    AuthorizationFailed(String),

    /// The NRF refused an access token request (TS 29.510 §5.4.2.2). It carries the
    /// refusal's code and nothing else of the answer, whose text could hold a token
    /// or a client assertion (#2626).
    #[error("Authorization failed: NRF token request failed (HTTP {status}): {code}")]
    TokenRequestRefused {
        /// The answer's HTTP status.
        status: u16,
        /// Its error code.
        code: crate::oauth::TokenRefusalCode,
    },

    /// Resource not found
    #[error("Resource not found: {0}")]
    NotFound(String),

    /// Conflict
    #[error("Conflict: {0}")]
    Conflict(String),

    /// Internal error
    #[error("Internal error: {0}")]
    Internal(String),

    /// The request was **not sent**: the target producer reported overload and
    /// the consumer applied TS 29.500 §6.4.2.2 traffic abatement (#65).
    ///
    /// A distinct variant rather than reusing [`Self::ServiceUnavailable`]
    /// because the two mean opposite things to a caller. A 503 from the producer
    /// says the request reached it and was refused; this says the request never
    /// left, so retrying the same target immediately is pointless while trying a
    /// different producer is not — and, unlike a 503, nothing on the producer
    /// side has any record of it.
    #[error("Request shed locally: target reported overload ({0})")]
    OverloadShed(String),
}

impl SbiError {
    /// Create an HTTP error from status code
    pub fn from_status(status: u16, message: impl Into<String>) -> Self {
        Self::HttpError {
            status,
            message: message.into(),
        }
    }

    /// Get the HTTP status code if this is an HTTP error
    pub fn status_code(&self) -> Option<u16> {
        match self {
            Self::HttpError { status, .. } => Some(*status),
            Self::NotFound(_) => Some(404),
            Self::Conflict(_) => Some(409),
            Self::AuthenticationFailed(_) => Some(401),
            Self::AuthorizationFailed(_) | Self::TokenRequestRefused { .. } => Some(403),
            Self::ServiceUnavailable(_) => Some(503),
            // #65: what the caller should report onward. The request was not
            // served, and 503 is the status a consumer of THIS NF should see when
            // its upstream producer is overloaded (TS 29.500 §5.2.7.2).
            Self::OverloadShed(_) => Some(503),
            Self::Timeout => Some(408),
            _ => None,
        }
    }

    /// True when the request provably never left this NF, so it may be resent to
    /// another producer whatever its method (#664, #2385; TS 29.500 §5.2.8,
    /// RFC 9110 §9.2.2). Only [`Self::ConnectionError`] and [`Self::ScpUnreachable`]: every
    /// other failure either reached the peer or may have, or is of a request that no other
    /// producer may get ([`Self::UnexpectedPeer`]).
    pub fn is_undelivered(&self) -> bool {
        matches!(self, Self::ConnectionError(_) | Self::ScpUnreachable(_))
    }

    /// True when this NF did not try to reach the producer: it got no access token for it, held
    /// the request back as the producer is overloaded, or reached no SCP. That says nothing of
    /// the producer or its address, so what a discovery found stays (#3967).
    pub fn is_untried(&self) -> bool {
        matches!(
            self,
            Self::AuthenticationFailed(_) | Self::OverloadShed(_) | Self::ScpUnreachable(_)
        )
    }

    /// Whether a request with this HTTP method may now be sent to another producer (TS
    /// 29.500 §5.2.8): it was not delivered, or an SCP reported the producer as not
    /// reachable and the method is idempotent.
    pub fn may_go_elsewhere(&self, method: &str) -> bool {
        self.is_undelivered() || matches!(self, Self::TargetNotReached(_)) && idempotent(method)
    }

    /// [`Self::is_retryable`] for a request with this HTTP method. A request that
    /// was sent and got no answer ([`Self::Timeout`]) or failed after it was sent
    /// ([`Self::SentButFailed`]) may have been processed, so it is retried only when
    /// the method is idempotent (TS 29.500 §5.2.8, RFC 9110 §9.2.2; #2442). A
    /// connection that was never set up, a 503 or a 429 is retryable for any method.
    pub fn is_retryable_for(&self, method: &str) -> bool {
        match self {
            Self::Timeout | Self::SentButFailed(_) | Self::TargetNotReached(_) => {
                idempotent(method)
            }
            _ => self.is_retryable(),
        }
    }

    /// Check if this is a retryable error
    pub fn is_retryable(&self) -> bool {
        matches!(
            self,
            Self::Timeout
                | Self::ConnectionError(_)
                | Self::ScpUnreachable(_)
                | Self::ServiceUnavailable(_)
                | Self::HttpError { status: 503, .. }
                | Self::HttpError { status: 429, .. }
        )
    }
}

/// RFC 9110 §9.2.2.
fn idempotent(method: &str) -> bool {
    ["GET", "HEAD", "OPTIONS", "PUT", "DELETE"]
        .iter()
        .any(|m| m.eq_ignore_ascii_case(method))
}

/// Result type for SBI operations
pub type SbiResult<T> = Result<T, SbiError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_error_status_code() {
        let err = SbiError::from_status(404, "Not found");
        assert_eq!(err.status_code(), Some(404));

        let err = SbiError::NotFound("resource".to_string());
        assert_eq!(err.status_code(), Some(404));
    }

    #[test]
    fn test_retryable_errors() {
        assert!(SbiError::Timeout.is_retryable());
        assert!(SbiError::ServiceUnavailable("test".to_string()).is_retryable());
        assert!(!SbiError::NotFound("test".to_string()).is_retryable());
    }

    /// #2385: only a connection that was never set up counts as undelivered; a
    /// failure after send is retried only for an idempotent method.
    #[test]
    fn only_a_failed_connection_is_undelivered_2385() {
        let sent = || SbiError::SentButFailed("h3 recv_response: reset".to_string());
        assert!(SbiError::ConnectionError("refused".to_string()).is_undelivered());
        for err in [
            sent(),
            SbiError::Timeout,
            SbiError::HyperError("stream reset".to_string()),
            SbiError::TlsError("handshake".to_string()),
        ] {
            assert!(!err.is_undelivered(), "{err:?}");
        }
        assert!(!sent().is_retryable());
        for method in ["GET", "put", "DELETE", "HEAD", "OPTIONS"] {
            assert!(sent().is_retryable_for(method), "{method}");
        }
        for method in ["POST", "PATCH"] {
            assert!(!sent().is_retryable_for(method), "{method}");
        }
        // #2442: a timed-out request may have been processed too.
        assert!(!SbiError::Timeout.is_retryable_for("POST"));
        assert!(!SbiError::Timeout.is_retryable_for("PATCH"));
        assert!(SbiError::Timeout.is_retryable_for("GET"));
        assert!(SbiError::ConnectionError("refused".to_string()).is_retryable_for("POST"));
        assert!(SbiError::from_status(503, "busy").is_retryable_for("POST"));
        assert!(!SbiError::NotFound("x".to_string()).is_retryable_for("GET"));
    }
}
