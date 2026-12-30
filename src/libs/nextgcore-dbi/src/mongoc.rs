//! MongoDB Interface
//!
//! Provides MongoDB connection management and database operations.
//! Ported from lib/dbi/nextgcore-mongoc.c in the C implementation.

use crate::store::{run_blocking, Collection, Store};
use mongodb::options::ClientOptions;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use thiserror::Error;

/// The server-selection and connect timeout every store client gets when its URI
/// sets none (#1462). The driver's default is 30 s and no shipped `db_uri` sets
/// either option, so with the store down each startup attempt and each runtime read
/// waited 30 s: hssd took about 158 s to refuse to start (past a k8s liveness probe)
/// and every udrd Nudr read held its request far past any consumer's budget. With
/// 1 s, an unreachable store fails within about 1 s, the value pcfd has used since
/// #1457. An operator who wants longer (a replica set that takes a while to elect a
/// primary) sets `serverSelectionTimeoutMS` / `connectTimeoutMS` in the URI, which
/// always wins.
pub const STORE_DEFAULT_TIMEOUT: Duration = Duration::from_millis(1000);

/// Bound `options`' server selection and connect at [`STORE_DEFAULT_TIMEOUT`], for
/// each one the URI did not set itself (#1462).
pub fn bound_store_timeouts(options: &mut ClientOptions) {
    options
        .server_selection_timeout
        .get_or_insert(STORE_DEFAULT_TIMEOUT);
    options.connect_timeout.get_or_insert(STORE_DEFAULT_TIMEOUT);
}

/// Database interface error types
///
/// Callers log these errors, so neither `Display` nor `Debug` shows the identity of a
/// subscriber (#3878). The identity stays in the variant for the caller.
#[derive(Error)]
pub enum DbiError {
    #[error("MongoDB error: {0}")]
    MongoDb(#[from] mongodb::error::Error),
    #[error("BSON error: {0}")]
    Bson(#[from] mongodb::bson::de::Error),
    #[error("No database URI provided")]
    NoDbUri,
    /// The URI has credentials and does not parse. The driver's own text can quote a
    /// part of the password, so it is not kept.
    #[error(
        "the MongoDB connection URI is not valid (its user name and password must be \
         percent-encoded)"
    )]
    InvalidDbUri,
    #[error("Database not initialized")]
    NotInitialized,
    #[error("Invalid SUPI format")]
    InvalidSupi(String),
    /// The `{ueId}` type prefix is not one the subscriber store is keyed by
    /// ([`crate::types::NEXTGCORE_UE_ID_TYPES`]). A request error, not a storage one.
    #[error("Unsupported ueId type")]
    UnsupportedUeIdType(String),
    #[error("Subscriber not found")]
    SubscriberNotFound(String),
    #[error("Field not found: {0}")]
    FieldNotFound(String),
    #[error("Session not found for S-NSSAI/DNN")]
    SessionNotFound,
    #[error("Parse error: {0}")]
    ParseError(String),
    #[error("Retry needed")]
    Retry,
    /// The store did not answer a call in time. A write may have been done, or may still be
    /// done later: the result is unknown (#2930).
    #[error("the store did not answer within {0:?}; a write may have been done")]
    Timeout(Duration),
    /// Too many calls wait for the store already; this one was not sent (#2930).
    #[error("too many calls wait for the store, this one was not sent")]
    Busy,
}

impl DbiError {
    /// Whether the connection URI itself is wrong, so that another attempt with it
    /// fails the same way.
    pub fn is_invalid_uri(&self) -> bool {
        use mongodb::error::ErrorKind;
        match self {
            DbiError::NoDbUri | DbiError::InvalidDbUri => true,
            DbiError::MongoDb(e) => matches!(*e.kind, ErrorKind::InvalidArgument { .. }),
            _ => false,
        }
    }
}

impl std::fmt::Debug for DbiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            // The driver's own `Debug` says more than its `Display`.
            DbiError::MongoDb(e) => f.debug_tuple("MongoDb").field(e).finish(),
            _ => std::fmt::Display::fmt(self, f),
        }
    }
}

/// Result type for database operations
pub type DbiResult<T> = Result<T, DbiError>;

/// MongoDB connection state
#[derive(Debug, Default)]
pub struct NextgcoreMongoc {
    pub initialized: bool,
    pub name: String,
    pub database: Option<Store>,
    pub masked_db_uri: Option<String>,
}

/// Database interface with subscriber collection
#[derive(Debug, Default)]
pub struct NextgcoreDbi {
    pub mongoc: NextgcoreMongoc,
    pub subscriber_collection: Option<Collection>,
}

/// Global singleton for database interface
static NEXTGCORE_DBI: OnceLock<Arc<Mutex<NextgcoreDbi>>> = OnceLock::new();

/// Get the global database interface instance
pub fn nextgcore_mongoc() -> Arc<Mutex<NextgcoreDbi>> {
    NEXTGCORE_DBI
        .get_or_init(|| Arc::new(Mutex::new(NextgcoreDbi::default())))
        .clone()
}

/// `db_uri` as a log line may show it: without the user name, the password and the
/// options, which can hold secrets too. Also for a URI the driver refuses, so everything
/// before the last `@` goes: a password that is not percent-encoded can hold any
/// character.
pub fn masked_db_uri(db_uri: &str) -> String {
    let scheme = ["mongodb://", "mongodb+srv://"]
        .into_iter()
        .find(|s| db_uri.starts_with(s))
        .unwrap_or_default();
    let rest = &db_uri[scheme.len()..];
    let (user, hosts) = match rest.rsplit_once('@') {
        Some((_, hosts)) => ("***@", hosts),
        None => ("", rest),
    };
    let hosts = hosts.split('?').next().unwrap_or_default();
    format!("{scheme}{user}{hosts}")
}

/// Parse `db_uri`. The error never holds a part of its credentials
/// ([`DbiError::InvalidDbUri`]).
pub fn parse_db_uri(db_uri: &str) -> DbiResult<ClientOptions> {
    let options = ClientOptions::parse(db_uri).map_err(|e| uri_error(db_uri, e))?;
    // The driver takes `mongodb://u:123/pw@h` for the port 123 of the host `u`. Each error of
    // the connection would then name a part of the password.
    let before_options = db_uri.split('?').next().unwrap_or_default();
    if options.credential.is_none() && before_options.contains('@') {
        return Err(DbiError::InvalidDbUri);
    }
    Ok(options)
}

/// What a caller gets to see of the driver's error for `db_uri`.
pub(crate) fn uri_error(db_uri: &str, e: mongodb::error::Error) -> DbiError {
    match *e.kind {
        mongodb::error::ErrorKind::InvalidArgument { .. } if db_uri.contains('@') => {
            DbiError::InvalidDbUri
        }
        _ => e.into(),
    }
}

/// Connect to `db_uri` and ping it. The global lock is not taken: every read of the
/// store takes it, and must not wait here for a server that does not answer (#2964).
fn open_store(db_uri: &str) -> DbiResult<Store> {
    if db_uri.is_empty() {
        log::error!("No DB_URI");
        return Err(DbiError::NoDbUri);
    }
    let masked_uri = masked_db_uri(db_uri);
    let store = Store::connect(db_uri).map_err(|e| {
        if e.is_invalid_uri() {
            return e;
        }
        log::warn!("Failed to connect to server [{masked_uri}]: {e}");
        DbiError::Retry
    })?;
    log::info!("MongoDB URI: '{masked_uri}'");
    Ok(store)
}

impl NextgcoreMongoc {
    fn install(&mut self, store: Store, db_uri: &str) {
        *self = NextgcoreMongoc {
            initialized: true,
            name: store.name().to_string(),
            database: Some(store),
            masked_db_uri: Some(masked_db_uri(db_uri)),
        };
    }
}

/// Initialize MongoDB connection
///
/// # Arguments
/// * `db_uri` - MongoDB connection URI
///
/// # Returns
/// * `Ok(())` on success
/// * `Err(DbiError::NoDbUri)` if URI is empty
/// * `Err(DbiError::Retry)` if connection failed but can be retried
pub fn nextgcore_mongoc_init(db_uri: &str) -> DbiResult<()> {
    let store = open_store(db_uri)?;
    let dbi = nextgcore_mongoc();
    let mut dbi_guard = dbi.lock().unwrap();
    dbi_guard.mongoc.install(store, db_uri);
    Ok(())
}

/// Cleanup MongoDB connection
pub fn nextgcore_mongoc_final() {
    let dbi = nextgcore_mongoc();
    let mut dbi_guard = dbi.lock().unwrap();

    dbi_guard.mongoc.database = None;
    dbi_guard.mongoc.masked_db_uri = None;
    dbi_guard.mongoc.initialized = false;
}

/// Async wrapper for `nextgcore_dbi_init` — offloads the blocking MongoDB
/// connection and ping to a `spawn_blocking` thread so it does not stall
/// the tokio runtime when called from an async context (UDR, UDM, NRF).
pub async fn nextgcore_dbi_init_async(db_uri: String) -> DbiResult<()> {
    run_blocking(move || nextgcore_dbi_init(&db_uri)).await
}

/// Initialize database interface with subscriber collection
///
/// # Arguments
/// * `db_uri` - MongoDB connection URI
///
/// Note: this function performs blocking I/O (TCP + ping).  Call
/// [`nextgcore_dbi_init_async`] instead when running inside a tokio async context.
pub fn nextgcore_dbi_init(db_uri: &str) -> DbiResult<()> {
    let store = open_store(db_uri)?;
    let dbi = nextgcore_mongoc();
    let mut dbi_guard = dbi.lock().unwrap();
    dbi_guard.subscriber_collection = Some(store.collection("subscribers"));
    dbi_guard.mongoc.install(store, db_uri);
    Ok(())
}

/// Cleanup database interface
pub fn nextgcore_dbi_final() {
    let dbi = nextgcore_mongoc();
    {
        let mut dbi_guard = dbi.lock().unwrap();
        dbi_guard.subscriber_collection = None;
    }
    nextgcore_mongoc_final();
}

/// Get subscriber collection reference
pub fn get_subscriber_collection() -> DbiResult<Collection> {
    let dbi = nextgcore_mongoc();
    let dbi_guard = dbi.lock().unwrap();

    dbi_guard
        .subscriber_collection
        .clone()
        .ok_or(DbiError::NotInitialized)
}

/// Reset the global database interface to an uninitialised state.
///
/// **Only for use in tests.** Because `OnceLock` cannot be reset on stable
/// Rust, this replaces the inner `NextgcoreDbi` contents through the Mutex rather
/// than re-creating the lock.  Call this in `#[cfg(test)]` teardown to prevent
/// state from leaking between test cases.
#[cfg(any(test, feature = "test-helpers"))]
pub fn reset_for_tests() {
    let dbi = nextgcore_mongoc();
    let mut guard = dbi.lock().unwrap();
    guard.subscriber_collection = None;
    guard.mongoc.database = None;
    guard.mongoc.masked_db_uri = None;
    guard.mongoc.initialized = false;
    guard.mongoc.name = String::new();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #3878: the callers log these errors, with `{e}` and with `{e:?}`.
    #[test]
    fn an_error_does_not_show_the_subscriber_3878() {
        const SUPI: &str = "imsi-001010000003878";
        for (error, text) in [
            (
                DbiError::SubscriberNotFound(SUPI.into()),
                "Subscriber not found",
            ),
            (DbiError::InvalidSupi(SUPI.into()), "Invalid SUPI format"),
            (
                DbiError::UnsupportedUeIdType(SUPI.into()),
                "Unsupported ueId type",
            ),
        ] {
            assert_eq!(error.to_string(), text);
            assert_eq!(format!("{error:?}"), text);
        }
        let field = DbiError::FieldNotFound("security".into());
        assert_eq!(format!("{field:?}"), "Field not found: security");
    }

    /// #1462: every shipped URI shape (docker, k8s/Helm/EKS, EPC) sets neither
    /// timeout, and gets both bounded at 1 s instead of the driver's 30 s.
    #[test]
    fn a_uri_with_no_timeouts_gets_the_store_default() {
        for uri in [
            "mongodb://172.23.0.2/nextgcore",
            "mongodb://mongodb.nextg-system.svc.cluster.local:27017/nextgcore",
            "mongodb://mongodb:27017/nextgcore",
            "mongodb://u:p@h1,h2/nextgcore?replicaSet=rs0",
        ] {
            let mut options = ClientOptions::parse(uri).expect(uri);
            bound_store_timeouts(&mut options);
            assert_eq!(
                options.server_selection_timeout,
                Some(Duration::from_millis(1000)),
                "{uri}"
            );
            assert_eq!(
                options.connect_timeout,
                Some(Duration::from_millis(1000)),
                "{uri}"
            );
        }
    }

    /// #2964: while a connect waits for a server that does not answer, a read of the
    /// store does not wait with it.
    #[test]
    fn a_read_does_not_wait_for_a_connect_2964() {
        let connect = std::thread::spawn(|| nextgcore_dbi_init("mongodb://127.0.0.1:1/nextgcore"));
        std::thread::sleep(Duration::from_millis(300));
        let started = std::time::Instant::now();
        let _ = get_subscriber_collection();
        let took = started.elapsed();
        assert!(!connect.is_finished(), "the connect is still waiting");
        assert!(took < Duration::from_millis(200), "the read took {took:?}");
        assert!(matches!(connect.join(), Ok(Err(DbiError::Retry))));
    }

    /// #2964: only a wrong URI is final. A server that does not answer is not.
    #[test]
    fn only_a_wrong_uri_is_final_2964() {
        let error = |uri: &str| open_store(uri).expect_err("no store there");
        for uri in ["", "http://mongodb/nextgcore", "mongodb://"] {
            assert!(error(uri).is_invalid_uri(), "{uri:?}");
        }
        assert!(!error("mongodb://127.0.0.1:1/nextgcore").is_invalid_uri());
    }

    /// The init path applies the bound (#1462): a shipped-shape URI naming a port
    /// nothing listens on answers `Retry` in about 1 s, not after 30 s. The store stays
    /// uninitialised, so no other test's view of the global changes.
    #[test]
    fn an_unreachable_store_answers_retry_within_the_bound() {
        let started = std::time::Instant::now();
        let result = nextgcore_dbi_init("mongodb://127.0.0.1:1/nextgcore");
        let took = started.elapsed();
        assert!(matches!(result, Err(DbiError::Retry)), "{result:?}");
        assert!(
            took < Duration::from_secs(5),
            "took {took:?}: the 30 s driver default"
        );
        assert!(
            took >= Duration::from_millis(900),
            "took {took:?}: it did wait for selection"
        );
    }

    /// An operator's own value wins, in any case spelling, and each option is
    /// defaulted independently of the other.
    #[test]
    fn a_uri_that_sets_a_timeout_keeps_it() {
        let mut options = ClientOptions::parse(
            "mongodb://h/nextgcore?serverselectiontimeoutms=5000&connectTimeoutMS=3000",
        )
        .unwrap();
        bound_store_timeouts(&mut options);
        assert_eq!(
            options.server_selection_timeout,
            Some(Duration::from_secs(5))
        );
        assert_eq!(options.connect_timeout, Some(Duration::from_secs(3)));

        let mut options =
            ClientOptions::parse("mongodb://h/nextgcore?serverSelectionTimeoutMS=4000").unwrap();
        bound_store_timeouts(&mut options);
        assert_eq!(
            options.server_selection_timeout,
            Some(Duration::from_secs(4))
        );
        assert_eq!(options.connect_timeout, Some(Duration::from_millis(1000)));
    }

    #[test]
    fn test_masked_db_uri() {
        let uri = "mongodb://user:password@localhost:27017/nextgcore";
        let masked = masked_db_uri(uri);
        assert_eq!(masked, "mongodb://***@localhost:27017/nextgcore");

        let uri_no_auth = "mongodb://localhost:27017/nextgcore";
        let masked_no_auth = masked_db_uri(uri_no_auth);
        assert_eq!(masked_no_auth, "mongodb://localhost:27017/nextgcore");
    }

    /// #3159: neither the masked URI nor the error of a URI that does not parse holds
    /// a part of the password, also when it is not percent-encoded.
    #[test]
    fn no_text_about_a_uri_holds_its_password_3159() {
        for (uri, masked) in [
            ("mongodb://u:pw1@h:27017/db", "mongodb://***@h:27017/db"),
            ("mongodb+srv://u:pw1@h/db", "mongodb+srv://***@h/db"),
            ("mongodb://u:pw1@pw2@h/db", "mongodb://***@h/db"),
            ("mongodb://u:pw1/pw2@h/db", "mongodb://***@h/db"),
            ("mongodb://u:pw1/pw2@h", "mongodb://***@h"),
            ("mongodb://u:pw1?pw2@h/db", "mongodb://***@h/db"),
            ("mongodb://u:pw1://pw2@h/db", "mongodb://***@h/db"),
            ("u:pw1://pw2@h/db", "***@h/db"),
            ("mongodb://u:12/pw2@h", "mongodb://***@h"),
            (
                "mongodb://h1,h2/db?tls=true&tlsCertificateKeyFilePassword=pw1",
                "mongodb://h1,h2/db",
            ),
        ] {
            assert_eq!(masked_db_uri(uri), masked, "{uri}");
            for e in [parse_db_uri(uri).err(), crate::store::call_limit(uri).err()]
                .into_iter()
                .flatten()
            {
                let text = format!("{e} {e:?}");
                assert!(!text.contains("pw"), "{uri}: {text}");
                assert!(e.is_invalid_uri(), "{uri}: {text}");
            }
        }
        // What the driver alone would say.
        let driver = ClientOptions::parse("mongodb://u:pw1/pw2@h").unwrap_err();
        assert!(driver.to_string().contains("pw1"), "{driver}");
        // A URI without credentials keeps the driver's reason.
        let e = parse_db_uri("mongodb://h:port/db").unwrap_err();
        assert!(e.to_string().contains("port must be valid"), "{e}");
        assert!(parse_db_uri("mongodb://u:p%2Fw@h/db").is_ok());
    }
}

//
// B4.6: Distributed Database Support (6G Feature)
//

/// Database replication modes
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplicationMode {
    /// Primary-secondary replication
    PrimarySecondary,
    /// Multi-primary (active-active)
    MultiPrimary,
    /// Sharded cluster
    Sharded,
}

/// Database node role
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeRole {
    /// Primary node (read/write)
    Primary,
    /// Secondary node (read-only replica)
    Secondary,
    /// Arbiter (voting only, no data)
    Arbiter,
}

/// Database node information
#[derive(Debug, Clone)]
pub struct DbNode {
    /// Node host
    pub host: String,
    /// Node port
    pub port: u16,
    /// Node role
    pub role: NodeRole,
    /// Node health status
    pub healthy: bool,
    /// Replication lag (seconds)
    pub replication_lag_sec: Option<f64>,
}

impl DbNode {
    /// Create a new database node
    pub fn new(host: impl Into<String>, port: u16, role: NodeRole) -> Self {
        DbNode {
            host: host.into(),
            port,
            role,
            healthy: true,
            replication_lag_sec: None,
        }
    }

    /// Get connection string for this node
    pub fn connection_string(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

/// Distributed database coordinator
pub struct DistributedDbCoordinator {
    /// Replication mode
    mode: ReplicationMode,
    /// Database nodes
    nodes: Vec<DbNode>,
    /// Active read preference
    read_preference: ReadPreference,
    /// Write concern level
    write_concern: WriteConcern,
}

/// Read preference for distributed queries
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadPreference {
    /// Read from primary only
    Primary,
    /// Read from primary, fall back to secondary if primary unavailable
    PrimaryPreferred,
    /// Read from secondary only
    Secondary,
    /// Read from secondary, fall back to primary if no secondary available
    SecondaryPreferred,
    /// Read from nearest node (lowest latency)
    Nearest,
}

/// Write concern for distributed writes
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteConcern {
    /// Write to primary only (no replication confirmation)
    Unacknowledged,
    /// Write to primary, wait for acknowledgment
    Acknowledged,
    /// Write to majority of nodes
    Majority,
    /// Write to all nodes
    All,
}

impl DistributedDbCoordinator {
    /// Create a new distributed database coordinator
    pub fn new(mode: ReplicationMode) -> Self {
        DistributedDbCoordinator {
            mode,
            nodes: Vec::new(),
            read_preference: ReadPreference::PrimaryPreferred,
            write_concern: WriteConcern::Majority,
        }
    }

    /// Add a database node
    pub fn add_node(&mut self, node: DbNode) {
        self.nodes.push(node);
    }

    /// Remove a database node
    pub fn remove_node(&mut self, host: &str, port: u16) {
        self.nodes
            .retain(|node| !(node.host == host && node.port == port));
    }

    /// Get all nodes
    pub fn nodes(&self) -> &[DbNode] {
        &self.nodes
    }

    /// Get primary nodes
    pub fn primary_nodes(&self) -> Vec<&DbNode> {
        self.nodes
            .iter()
            .filter(|node| node.role == NodeRole::Primary)
            .collect()
    }

    /// Get secondary nodes
    pub fn secondary_nodes(&self) -> Vec<&DbNode> {
        self.nodes
            .iter()
            .filter(|node| node.role == NodeRole::Secondary)
            .collect()
    }

    /// Get healthy nodes
    pub fn healthy_nodes(&self) -> Vec<&DbNode> {
        self.nodes.iter().filter(|node| node.healthy).collect()
    }

    /// Set read preference
    pub fn set_read_preference(&mut self, preference: ReadPreference) {
        self.read_preference = preference;
    }

    /// Get read preference
    pub fn read_preference(&self) -> ReadPreference {
        self.read_preference
    }

    /// Set write concern
    pub fn set_write_concern(&mut self, concern: WriteConcern) {
        self.write_concern = concern;
    }

    /// Get write concern
    pub fn write_concern(&self) -> WriteConcern {
        self.write_concern
    }

    /// Get replication mode
    pub fn mode(&self) -> ReplicationMode {
        self.mode
    }

    /// Select nodes for read operation based on preference
    pub fn select_read_nodes(&self) -> Vec<&DbNode> {
        match self.read_preference {
            ReadPreference::Primary => self
                .primary_nodes()
                .into_iter()
                .filter(|n| n.healthy)
                .collect(),
            ReadPreference::PrimaryPreferred => {
                let primary = self
                    .primary_nodes()
                    .into_iter()
                    .filter(|n| n.healthy)
                    .collect::<Vec<_>>();
                if !primary.is_empty() {
                    primary
                } else {
                    self.secondary_nodes()
                        .into_iter()
                        .filter(|n| n.healthy)
                        .collect()
                }
            }
            ReadPreference::Secondary => self
                .secondary_nodes()
                .into_iter()
                .filter(|n| n.healthy)
                .collect(),
            ReadPreference::SecondaryPreferred => {
                let secondary = self
                    .secondary_nodes()
                    .into_iter()
                    .filter(|n| n.healthy)
                    .collect::<Vec<_>>();
                if !secondary.is_empty() {
                    secondary
                } else {
                    self.primary_nodes()
                        .into_iter()
                        .filter(|n| n.healthy)
                        .collect()
                }
            }
            ReadPreference::Nearest => self.healthy_nodes(),
        }
    }

    /// Select nodes for write operation based on write concern
    pub fn select_write_nodes(&self) -> Vec<&DbNode> {
        match self.write_concern {
            WriteConcern::Unacknowledged | WriteConcern::Acknowledged => self
                .primary_nodes()
                .into_iter()
                .filter(|n| n.healthy)
                .take(1)
                .collect(),
            WriteConcern::Majority => {
                let all_nodes = self.healthy_nodes();
                let majority_count = (all_nodes.len() / 2) + 1;
                all_nodes.into_iter().take(majority_count).collect()
            }
            WriteConcern::All => self.healthy_nodes(),
        }
    }

    /// Check if cluster has quorum
    pub fn has_quorum(&self) -> bool {
        let healthy_count = self.healthy_nodes().len();
        let total_count = self.nodes.len();
        healthy_count > total_count / 2
    }

    /// Get replica set status
    pub fn get_status(&self) -> ReplicaSetStatus {
        let primary_count = self.primary_nodes().len();
        let secondary_count = self.secondary_nodes().len();
        let healthy_count = self.healthy_nodes().len();
        let unhealthy_count = self.nodes.len() - healthy_count;

        ReplicaSetStatus {
            mode: self.mode,
            total_nodes: self.nodes.len(),
            primary_nodes: primary_count,
            secondary_nodes: secondary_count,
            healthy_nodes: healthy_count,
            unhealthy_nodes: unhealthy_count,
            has_quorum: self.has_quorum(),
        }
    }

    /// Mark node as healthy/unhealthy
    pub fn set_node_health(&mut self, host: &str, port: u16, healthy: bool) {
        if let Some(node) = self
            .nodes
            .iter_mut()
            .find(|n| n.host == host && n.port == port)
        {
            node.healthy = healthy;
        }
    }

    /// Update replication lag for a node
    pub fn set_replication_lag(&mut self, host: &str, port: u16, lag_sec: f64) {
        if let Some(node) = self
            .nodes
            .iter_mut()
            .find(|n| n.host == host && n.port == port)
        {
            node.replication_lag_sec = Some(lag_sec);
        }
    }
}

/// Replica set status information
#[derive(Debug, Clone)]
pub struct ReplicaSetStatus {
    /// Replication mode
    pub mode: ReplicationMode,
    /// Total number of nodes
    pub total_nodes: usize,
    /// Number of primary nodes
    pub primary_nodes: usize,
    /// Number of secondary nodes
    pub secondary_nodes: usize,
    /// Number of healthy nodes
    pub healthy_nodes: usize,
    /// Number of unhealthy nodes
    pub unhealthy_nodes: usize,
    /// Whether cluster has quorum
    pub has_quorum: bool,
}

#[cfg(test)]
mod distributed_tests {
    use super::*;

    #[test]
    fn test_db_node_creation() {
        let node = DbNode::new("localhost", 27017, NodeRole::Primary);
        assert_eq!(node.host, "localhost");
        assert_eq!(node.port, 27017);
        assert_eq!(node.role, NodeRole::Primary);
        assert!(node.healthy);
    }

    #[test]
    fn test_coordinator_add_nodes() {
        let mut coordinator = DistributedDbCoordinator::new(ReplicationMode::PrimarySecondary);

        coordinator.add_node(DbNode::new("host1", 27017, NodeRole::Primary));
        coordinator.add_node(DbNode::new("host2", 27017, NodeRole::Secondary));
        coordinator.add_node(DbNode::new("host3", 27017, NodeRole::Secondary));

        assert_eq!(coordinator.nodes().len(), 3);
        assert_eq!(coordinator.primary_nodes().len(), 1);
        assert_eq!(coordinator.secondary_nodes().len(), 2);
    }

    #[test]
    fn test_read_preference_primary() {
        let mut coordinator = DistributedDbCoordinator::new(ReplicationMode::PrimarySecondary);

        coordinator.add_node(DbNode::new("host1", 27017, NodeRole::Primary));
        coordinator.add_node(DbNode::new("host2", 27017, NodeRole::Secondary));

        coordinator.set_read_preference(ReadPreference::Primary);
        let read_nodes = coordinator.select_read_nodes();

        assert_eq!(read_nodes.len(), 1);
        assert_eq!(read_nodes[0].role, NodeRole::Primary);
    }

    #[test]
    fn test_read_preference_primary_preferred_fallback() {
        let mut coordinator = DistributedDbCoordinator::new(ReplicationMode::PrimarySecondary);

        let mut primary = DbNode::new("host1", 27017, NodeRole::Primary);
        primary.healthy = false; // Primary unhealthy
        coordinator.add_node(primary);
        coordinator.add_node(DbNode::new("host2", 27017, NodeRole::Secondary));

        coordinator.set_read_preference(ReadPreference::PrimaryPreferred);
        let read_nodes = coordinator.select_read_nodes();

        // Should fall back to secondary
        assert_eq!(read_nodes.len(), 1);
        assert_eq!(read_nodes[0].role, NodeRole::Secondary);
    }

    #[test]
    fn test_write_concern_majority() {
        let mut coordinator = DistributedDbCoordinator::new(ReplicationMode::PrimarySecondary);

        coordinator.add_node(DbNode::new("host1", 27017, NodeRole::Primary));
        coordinator.add_node(DbNode::new("host2", 27017, NodeRole::Secondary));
        coordinator.add_node(DbNode::new("host3", 27017, NodeRole::Secondary));

        coordinator.set_write_concern(WriteConcern::Majority);
        let write_nodes = coordinator.select_write_nodes();

        // Majority of 3 is 2
        assert_eq!(write_nodes.len(), 2);
    }

    #[test]
    fn test_quorum() {
        let mut coordinator = DistributedDbCoordinator::new(ReplicationMode::PrimarySecondary);

        coordinator.add_node(DbNode::new("host1", 27017, NodeRole::Primary));
        coordinator.add_node(DbNode::new("host2", 27017, NodeRole::Secondary));
        coordinator.add_node(DbNode::new("host3", 27017, NodeRole::Secondary));

        // All healthy - has quorum
        assert!(coordinator.has_quorum());

        // Mark two as unhealthy - no quorum
        coordinator.set_node_health("host2", 27017, false);
        coordinator.set_node_health("host3", 27017, false);
        assert!(!coordinator.has_quorum());
    }

    #[test]
    fn test_replica_set_status() {
        let mut coordinator = DistributedDbCoordinator::new(ReplicationMode::PrimarySecondary);

        coordinator.add_node(DbNode::new("host1", 27017, NodeRole::Primary));
        coordinator.add_node(DbNode::new("host2", 27017, NodeRole::Secondary));
        coordinator.add_node(DbNode::new("host3", 27017, NodeRole::Secondary));

        let status = coordinator.get_status();

        assert_eq!(status.total_nodes, 3);
        assert_eq!(status.primary_nodes, 1);
        assert_eq!(status.secondary_nodes, 2);
        assert_eq!(status.healthy_nodes, 3);
        assert_eq!(status.unhealthy_nodes, 0);
        assert!(status.has_quorum);
    }

    #[test]
    fn test_replication_lag() {
        let mut coordinator = DistributedDbCoordinator::new(ReplicationMode::PrimarySecondary);

        coordinator.add_node(DbNode::new("host1", 27017, NodeRole::Secondary));

        coordinator.set_replication_lag("host1", 27017, 2.5);

        let node = &coordinator.nodes()[0];
        assert_eq!(node.replication_lag_sec, Some(2.5));
    }

    #[test]
    fn test_remove_node() {
        let mut coordinator = DistributedDbCoordinator::new(ReplicationMode::PrimarySecondary);

        coordinator.add_node(DbNode::new("host1", 27017, NodeRole::Primary));
        coordinator.add_node(DbNode::new("host2", 27017, NodeRole::Secondary));

        assert_eq!(coordinator.nodes().len(), 2);

        coordinator.remove_node("host2", 27017);
        assert_eq!(coordinator.nodes().len(), 1);
    }
}
