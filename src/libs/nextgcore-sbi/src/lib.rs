//! NextGCore SBI (Service Based Interface) Library
//!
//! This crate provides HTTP/2 SBI operations for 5G core network functions.
//! It implements the 3GPP Service Based Interface using hyper and h2 crates.
//!
//! # Features
//!
//! - HTTP/2 client and server using hyper
//! - OpenAPI message serialization using serde_json
//! - Service types and constants matching 3GPP specifications
//! - NF instance and service discovery context management
//!
//! # Example
//!
//! ```rust,no_run
//! use nextgcore_sbi::{SbiClient, SbiClientConfig, SbiRequest, SbiResponse};
//!
//! async fn example() {
//!     // Create a client
//!     let client = SbiClient::with_host_port("localhost", 7777);
//!     
//!     // Send a GET request
//!     let response = client.get("/nnrf-nfm/v1/nf-instances").await;
//! }
//! ```
//!
//! # Modules
//!
//! - [`types`] - Service types, NF types, and enumerations
//! - [`constants`] - HTTP status codes, methods, headers, and other constants
//! - [`message`] - SBI message structures (request, response, headers)
//! - [`multipart`] - multipart/related N1/N2 binary containers (TS 29.500 §6.1.2.3)
//! - [`client`] - HTTP/2 client implementation
//! - [`server`] - HTTP/2 server implementation
//! - [`context`] - NF instance and service discovery context
//! - [`tls`] - TLS/mTLS configuration and certificate loading
//! - [`nf_instance_id`] - this NF's own pinnable `nfInstanceId` (issue #187)
//! - [`oauth`] - OAuth2 client credentials flow for 5G SBA
//! - [`overload`] - OCI/LCI overload & load control parse/emit + reaction
//! - [`error`] - Error types

pub mod binding; // Binding and Routing Binding Indications (TS 29.500 §6.12, #2385)
pub mod callback; // the 3gpp-Sbi-Callback header of notifications (#3445)
pub mod callback_auth; // callback routes authenticated by their own token, not a bearer (#1421)
pub mod cca_x5c; // The CCA's x5c chain and its NF-Instance-ID binding (issue #393)
pub mod cert_reload; // a listener uses renewed TLS files without a restart (#2929)
pub mod constants;
pub mod context;
pub mod crl_fetch;
pub mod data_loss;
pub mod data_restoration; // a UDR or UDM tells its consumers of a data loss (#2979)
pub mod datetime; // TS 29.571 DateTime <-> epoch seconds (issue #94)
pub mod delegated; // the SCP discovers the producer for this NF (#2931)
pub mod error;
mod expected_peer; // the certificate of a server names the NF instance that a request is for (#2839)
#[cfg(test)]
mod expected_peer_tests;
pub mod gad; // TS 29.572 GAD shapes and typed velocity, shared by lmfd and senfd (nextgsim#469)
#[cfg(feature = "6g-extensions")]
pub mod grpc; // SBI 2.0 gRPC support (B6.1)
pub mod heartbeat;
#[cfg(feature = "http3")]
pub mod http3; // HTTP/3 SBI transport prototype (issue #15, non-normative)
pub mod json_limits; // how deep a JSON body may nest
pub mod json_patch; // RFC 6902 JSON Patch engine (shared from nssfd, issue #96)
pub mod limited_warnings; // a warning that a peer can cause, at most once a minute
pub mod log_redact; // callback tokens never reach a log line (#940)
pub mod message;
pub mod message_priority; // SBI Message Priority: inherited by caused requests, first in overload (#2923)
pub mod moved_consumer; // a notification to a consumer that came back at another address (#4016)
#[cfg(test)]
mod moved_consumer_tests;
pub mod multipart;
pub mod nes; // NES idle/sleep state machine (issue #22, non-normative)
pub mod nf_addressing; // the NF host in ipv4Addresses / ipv6Addresses / fqdn by type (#1324)
pub mod nf_instance_id; // This NF's own pinnable nfInstanceId (issue #187)
pub mod nf_profiles; // #2178: NFProfiles shared by the NF that registers them and nrfd's tests
pub mod nf_status_notify; // the NFStatusNotify sender rule and per-subscription tokens (#2172)
pub mod nrf_tls; // how this NF dials its NRF: https + client certificate (#1617)
pub mod nsacf_selection; // the NSACF of an NSAC service area (#3008)
pub mod oauth;
pub mod ordered_delivery; // Notifications of a subscription: in order, tried again (#2638)
pub mod other_nrfs; // the NRF instances that the NRF may redirect to (#3360)
pub mod overload;
pub mod owner_binding; // a resource is managed by the consumer that created it (#1865)
pub mod peer_cert; // NF identity from a verified TLS peer certificate (issue #186)
pub mod producer_claims; // the issuer and the producer that a token names (#2913)
#[cfg(feature = "6g-extensions")]
pub mod pubsub;
mod redirect; // redirects to a known producer are followed (#2925)
mod resource_holder;
pub mod resource_scope; // resource/operation-level OAuth2 scopes, both ends (#1811)
pub mod restoration_run; // the UEs' data is given to a UDM again, paced (#3567)
pub mod revocation; // certificate revocation lists for TLS peers (#2928)
pub mod scp;
pub mod search_again;
pub mod security;
pub mod snssai_key; // an S-NSSAI as the key of a map (#3911)
pub mod subscriber; // which subscribers an NF serves, compared and set (#3511)
pub mod sweep; // one bounded per-peer sweep for refresh/renew/release passes (#2186)
pub mod test_support; // Shared test helpers (NOT cfg(test): other crates' tests use it)
pub mod throttle; // less traffic to a producer that answers 503 or 429 (#2922)
pub mod tls;
pub mod trace_context; // one trace ID for the requests of one procedure (#2932)
pub mod types; // Event-driven pub-sub (B6.1)
pub mod ue_containers; // the SOR and UPU containers, shared by ausfd and amfd (#3494)
pub mod uri_encode; // Percent-encoding for URI queries and form bodies (issue #101)
pub mod user_consent; // the user consent at the UDM, read and followed (#2893, #2906)

pub mod client;
pub mod client_cache; // at most so many clients, the least used one dropped (#2921)
mod conn_end; // how an HTTP/2 connection's end is logged (#1338)
pub mod conn_limits; // time-outs and connection limits of the SBI listener (#2911)
pub mod failed_accepts; // at most one WARN per client and minute (#3151)
pub mod selection; // producers by priority and capacity (#2919)
pub mod server;
pub mod service_list;

// Re-export commonly used types
pub use client::{RetryPolicy, SbiClient, SbiClientConfig};
pub use context::{global_context, NfInstance, NfService, NfStatus, NfSubscription, SbiContext};
pub use error::{SbiError, SbiResult};
#[cfg(feature = "6g-extensions")]
pub use grpc::{
    GrpcConfig, GrpcMetadata, GrpcMethod, GrpcServiceRegistry, GrpcServiceType, GrpcStatus,
};
pub use heartbeat::{
    global_heartbeat_manager, init_heartbeat_manager, spawn_heartbeat_worker, HeartbeatConfig,
    HeartbeatManager, HeartbeatRecord, HeartbeatStats, HeartbeatStatus,
};
#[cfg(feature = "http3")]
pub use http3::{Http3Client, Http3LoopbackServer, Http3ServerConfig};
pub use message::{
    Guami, InvalidParam, PlmnId, ProblemDetails, SNssai, SbiDiscoveryOption, SbiHeader,
    SbiHttpMessage, SbiMessageParams, SbiPart, SbiRequest, SbiResponse, Tai, UriComponents,
};
pub use multipart::MultipartBody;
pub use oauth::{
    authorize_bearer, authorize_bearer_aud, check_audience, AccessTokenClaims, AccessTokenError,
    AccessTokenRequest, AccessTokenResponse, JwksCache, OAuth2Client, TokenCache,
    OAUTH2_STANDARD_PATHS_ENV,
};
pub use overload::{
    reset_shed_policy_override, set_shed_policy_override, Lci, Oci, OverloadControl,
    OverloadRegistry, OverloadReporter, SendDecision, ShedPolicy, SHED_POLICY_ENV,
};
#[cfg(feature = "6g-extensions")]
pub use pubsub::{
    EventBroker, EventFilter, EventReplayBuffer, SbiEvent, SbiEventCategory, Subscription,
    SubscriptionId,
};
pub use scp::{Scps, SCP_ENV};
pub use security::{
    authorize_sbi_request, extract_bearer_token, NrfSecurityConfig, PqcKeyExchange, PqcSignature,
    PqcTlsConfig, SbiSecurityPolicy, TlsPaths, TlsVersion,
};
pub use server::{
    send_bad_request, send_error, send_forbidden, send_gateway_timeout, send_internal_error,
    send_method_not_allowed, send_method_not_allowed_with_allow, send_not_found,
    send_resource_uri_not_found, send_service_unavailable, send_unauthorized, SbiRequestHandler,
    SbiServer, SbiServerConfig, StreamId, DEFAULT_MAX_CONCURRENT_STREAMS, DEFAULT_MAX_FRAME_SIZE,
    DEFAULT_MAX_HEADER_LIST_SIZE, DEFAULT_MAX_REQUEST_BODY_SIZE,
};
pub use tls::{
    export_keying_material, export_n32_master_key, export_n32f_session_key, N32F_EXPORTER_KEY_LEN,
    N32F_EXPORTER_LABEL, N32_MASTER_EXPORTER_LABEL, N32_MASTER_KEY_LEN,
};
pub use types::{NfType, SbiAppError, SbiServiceType, UriScheme};

/// Initialize the SBI library
pub fn init() {
    // Initialize global context
    let _ = global_context();
}

/// Finalize the SBI library
pub fn finalize() {
    // Cleanup if needed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_init() {
        init();
        let _ctx = global_context();
        // Context is initialized
    }

    #[test]
    fn test_service_type_roundtrip() {
        let service_type = SbiServiceType::NnrfNfm;
        let name = service_type.to_name();
        let parsed = SbiServiceType::from_name(name);
        assert_eq!(parsed, Some(service_type));
    }

    #[test]
    fn test_request_builder() {
        let request = SbiRequest::get("/test")
            .with_param("key", "value")
            .with_header("Accept", "application/json");

        assert_eq!(request.header.method, "GET");
        assert_eq!(request.header.uri, "/test");
        assert_eq!(request.http.get_param("key"), Some(&"value".to_string()));
    }

    #[test]
    fn test_response_builder() {
        let response = SbiResponse::ok().with_body(r#"{"status":"ok"}"#, "application/json");

        assert!(response.is_success());
        assert_eq!(response.status, 200);
    }

    #[test]
    fn test_problem_details_serialization() {
        let problem = ProblemDetails::with_status(404)
            .with_title("Not Found")
            .with_detail("The requested resource was not found")
            .with_cause("RESOURCE_NOT_FOUND");

        let json = serde_json::to_string(&problem).unwrap();
        assert!(json.contains("404"));
        assert!(json.contains("Not Found"));
        assert!(json.contains("RESOURCE_NOT_FOUND"));

        let parsed: ProblemDetails = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.status, Some(404));
    }
}
