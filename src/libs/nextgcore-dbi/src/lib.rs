//! NextGCore Database Interface Library
//!
//! This crate provides MongoDB operations for subscriber data.
//! Ported from lib/dbi/ in the C implementation.

/// A stand-in MongoDB server; never compiled into production builds.
#[cfg(any(test, feature = "test-helpers"))]
pub mod fake_mongo;
pub mod federation;
pub mod given_slices;
pub mod graphdb; // B4.4: Graph database support
pub mod ims;
pub mod ims_registration;
pub mod mongoc;
pub mod session;
pub mod store;
pub mod subscription;
/// In-memory subscriber backend for hermetic unit tests (WSB-6); never
/// compiled into production builds.
#[cfg(any(test, feature = "test-helpers"))]
pub mod test_store;
pub mod tsdb; // B4.5: Time-series database support
pub mod types; // B4.7: Data federation (cross-operator sharing)

#[cfg(test)]
mod property_tests;

// Re-export the mongodb crate for consumers that need direct collection access
pub use mongodb;

// Re-export commonly used types
pub use federation::{
    AccessPolicy, AggregationFunction, AnonymizationMethod, ExchangeProtocol, FederatedQuery,
    FederatedResponse, FederationClient, FederationError, FederationResult, OperatorId, QueryType,
};
pub use graphdb::{
    CypherQuery, GraphDbClient, GraphDbError, GraphDbResult, GraphNode, GraphRelationship,
    NetworkTopology, PropertyValue,
};
pub use ims::{
    nextgcore_dbi_ims_data, nextgcore_dbi_ims_subscriber, nextgcore_dbi_msisdn_data,
    NextgcoreImsKey, NextgcoreImsSubscriber, NextgcoreMsisdnData,
};
pub use mongoc::{
    masked_db_uri, nextgcore_dbi_final, nextgcore_dbi_init, nextgcore_dbi_init_async,
    nextgcore_mongoc, nextgcore_mongoc_final, nextgcore_mongoc_init, parse_db_uri, DbiError,
    DbiResult, NextgcoreDbi, NextgcoreMongoc,
};
pub use session::nextgcore_dbi_session_data;
pub use store::{run_blocking, Collection, Store};
pub use subscription::{
    nextgcore_dbi_auth_info, nextgcore_dbi_auth_info_async, nextgcore_dbi_increment_sqn,
    nextgcore_dbi_increment_sqn_async, nextgcore_dbi_policy_subscription_async,
    nextgcore_dbi_subscription_data, nextgcore_dbi_subscription_data_5g_async,
    nextgcore_dbi_subscription_data_async, nextgcore_dbi_update_imeisv,
    nextgcore_dbi_update_imeisv_async, nextgcore_dbi_update_mme, nextgcore_dbi_update_sqn,
    nextgcore_dbi_update_sqn_async, nextgcore_dbi_update_sqn_since,
    nextgcore_dbi_update_sqn_since_async, NextgcoreDbiAuthInfo,
};
pub use tsdb::{
    DataPoint, MetricStats, NetworkMetricsCollector, TimeSeries, Timestamp, TsDbClient, TsDbError,
    TsDbResult,
};
pub use types::*;
