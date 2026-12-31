//! The MongoDB calls of every program, each with a time limit (#2930).
//!
//! The driver limits only how long it looks for a server and connects. It reads
//! `socketTimeoutMS` from the URI and does not use it, and its synchronous API cannot be
//! interrupted. So [`Collection`] runs the driver's futures itself, and drops one that is
//! not done in time. The calls after it get a new client: the connection pool of the old one
//! keeps the dropped requests in its queue, and would be blocked by them for a long time
//! after the store works again.
//!
//! After [`DbiError::Timeout`] of a write nobody knows whether it was done, or will be: the
//! server may still work on it. The caller must not report it as undone, and a repetition
//! must be safe. [`DbiError::Busy`] and the driver's own errors for a server it cannot reach
//! mean that nothing was sent.

use std::future::Future;
use std::pin::pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

use mongodb::bson::{doc, Document};
use mongodb::options::{
    ClientOptions, ConnectionString, EstimatedDocumentCountOptions, FindOneAndUpdateOptions,
    FindOneOptions, FindOptions, IndexOptions, ReplaceOptions, ReturnDocument, UpdateOptions,
};
use mongodb::results::{DeleteResult, InsertOneResult, UpdateResult};
use mongodb::IndexModel;

use crate::mongoc::{
    bound_store_timeouts, parse_db_uri, uri_error, DbiError, DbiResult, STORE_DEFAULT_TIMEOUT,
};

/// What a call may take on top of the server selection.
const CALL_MARGIN: Duration = Duration::from_secs(1);

/// The most calls of [`run_blocking`] at a time. The runtime has 512 threads for blocking
/// work, and what needs no database must get one of them when the store hangs.
const MAX_BLOCKING_CALLS: usize = 128;

/// How long [`run_blocking`] waits for one of [`MAX_BLOCKING_CALLS`].
const MAX_WAIT: Duration = Duration::from_secs(2);

/// Documents in one batch of [`Collection::find`].
const BATCH: u32 = 500;

static BLOCKING_CALLS: tokio::sync::Semaphore =
    tokio::sync::Semaphore::const_new(MAX_BLOCKING_CALLS);

/// Run `calls`, which use a [`Collection`], on a thread for blocking work.
pub async fn run_blocking<T, E>(
    calls: impl FnOnce() -> Result<T, E> + Send + 'static,
) -> Result<T, E>
where
    T: Send + 'static,
    E: From<DbiError> + Send + 'static,
{
    let Ok(permit) = tokio::time::timeout(MAX_WAIT, BLOCKING_CALLS.acquire()).await else {
        return Err(DbiError::Busy.into());
    };
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        calls()
    })
    .await
    .unwrap_or_else(|e| Err(DbiError::ParseError(format!("spawn_blocking panicked: {e}")).into()))
}

struct Unpark(std::thread::Thread);

impl Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

/// Wait for `call` on this thread, for at most `limit`.
fn within<T>(
    limit: Duration,
    call: impl Future<Output = mongodb::error::Result<T>>,
) -> DbiResult<T> {
    let mut call = pin!(call);
    let waker = Waker::from(Arc::new(Unpark(std::thread::current())));
    let mut context = Context::from_waker(&waker);
    let started = Instant::now();
    loop {
        if let Poll::Ready(result) = call.as_mut().poll(&mut context) {
            return Ok(result?);
        }
        match limit.checked_sub(started.elapsed()) {
            Some(left) if !left.is_zero() => std::thread::park_timeout(left),
            _ => return Err(DbiError::Timeout(limit)),
        }
    }
}

/// The time limit of a call: `socketTimeoutMS` of the URI, else 1 s more than the server
/// selection may take, 2 s when the URI sets neither.
pub(crate) fn call_limit(uri: &str) -> DbiResult<Duration> {
    let uri = ConnectionString::parse(uri).map_err(|e| uri_error(uri, e))?;
    // For MongoDB 0 is "no limit", which a caller here never has.
    let set = uri.socket_timeout.filter(|t| !t.is_zero());
    Ok(set.unwrap_or_else(|| {
        uri.server_selection_timeout
            .unwrap_or(STORE_DEFAULT_TIMEOUT)
            .saturating_add(CALL_MARGIN)
    }))
}

/// The client of a [`Store`] and its collections, with the number of clients before it.
#[derive(Debug)]
struct Link {
    options: ClientOptions,
    client: Mutex<(u64, mongodb::Client)>,
    limit: Duration,
}

impl Link {
    fn lock(&self) -> MutexGuard<'_, (u64, mongodb::Client)> {
        self.client.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Wait for `call` with client `number`; when it is not done in time, that client gets no
    /// further calls.
    fn wait<T>(
        &self,
        number: u64,
        limit: Duration,
        call: impl Future<Output = mongodb::error::Result<T>>,
    ) -> DbiResult<T> {
        let result = within(limit, call);
        if matches!(result, Err(DbiError::Timeout(_))) {
            let mut current = self.lock();
            if current.0 == number {
                match mongodb::Client::with_options(self.options.clone()) {
                    Ok(client) => *current = (number + 1, client),
                    Err(e) => log::warn!("No new MongoDB client: {e}"),
                }
            }
        }
        result
    }
}

/// A MongoDB database that answered a ping.
#[derive(Debug, Clone)]
pub struct Store {
    link: Arc<Link>,
    name: String,
}

impl Store {
    /// Connect to `uri`. The database is the URI's, else the default one. Blocking.
    pub fn connect(uri: &str) -> DbiResult<Self> {
        Self::connect_within(uri, STORE_DEFAULT_TIMEOUT)
    }

    /// As [`Self::connect`], but look for a server for up to `selection` when the URI has no
    /// `serverSelectionTimeoutMS`. No error holds a part of the URI's credentials.
    pub fn connect_within(uri: &str, selection: Duration) -> DbiResult<Self> {
        if uri.is_empty() {
            return Err(DbiError::NoDbUri);
        }
        let limit = call_limit(uri)?;
        let mut first = parse_db_uri(uri)?;
        let mut options = first.clone();
        bound_store_timeouts(&mut options);
        let selection = *first.server_selection_timeout.get_or_insert(selection);
        bound_store_timeouts(&mut first);
        let name = options
            .default_database
            .clone()
            .unwrap_or_else(|| crate::types::NEXTGCORE_DEFAULT_DB_NAME.to_string());
        let client = mongodb::Client::with_options(first)?;
        let ping = client.database(&name);
        let time = limit.max(selection.saturating_add(CALL_MARGIN));
        within(time, ping.run_command(doc! { "ping": 1 }, None))?;
        let link = Arc::new(Link {
            options,
            client: Mutex::new((0, client)),
            limit,
        });
        Ok(Self { link, name })
    }

    /// The same server, another database.
    pub fn with_database(&self, name: &str) -> Self {
        Self {
            link: Arc::clone(&self.link),
            name: name.to_string(),
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn collection(&self, name: &str) -> Collection {
        Collection {
            link: Arc::clone(&self.link),
            database: self.name.clone(),
            name: name.to_string(),
        }
    }
}

type Inner = mongodb::Collection<Document>;

/// A MongoDB collection. Each call blocks, and ends with [`DbiError::Timeout`] when the
/// store does not answer in time.
#[derive(Debug, Clone)]
pub struct Collection {
    link: Arc<Link>,
    database: String,
    name: String,
}

impl Collection {
    /// The collection at the client of now, and the number of that.
    fn now(&self) -> (u64, Inner) {
        let current = self.link.lock();
        let database = current.1.database(&self.database);
        (current.0, database.collection(&self.name))
    }

    fn call<T, F>(&self, call: impl FnOnce(Inner) -> F) -> DbiResult<T>
    where
        F: Future<Output = mongodb::error::Result<T>>,
    {
        let (number, inner) = self.now();
        self.link.wait(number, self.link.limit, call(inner))
    }

    /// Another collection of the same database.
    pub fn beside(&self, name: &str) -> Self {
        Self {
            name: name.to_string(),
            ..self.clone()
        }
    }

    pub fn find_one(
        &self,
        filter: Document,
        options: impl Into<Option<FindOneOptions>>,
    ) -> DbiResult<Option<Document>> {
        let mut options = options.into().unwrap_or_default();
        options.max_time.get_or_insert(self.link.limit);
        self.call(|c| async move { c.find_one(filter, options).await })
    }

    /// The documents that match. The limit is for each batch the server sends, not for all
    /// of them, so a large collection can be read.
    pub fn find(&self, filter: Document) -> DbiResult<Documents> {
        // No `max_time`: for a cursor the server adds up the time of all batches.
        let options = FindOptions::builder().batch_size(BATCH).build();
        let (number, inner) = self.now();
        let limit = self.link.limit;
        let cursor = self.link.wait(number, limit, inner.find(filter, options))?;
        Ok(Documents {
            cursor: Some(cursor),
            link: Arc::clone(&self.link),
            number,
        })
    }

    /// How many documents the collection has, by its metadata: that takes the same time for
    /// every size.
    pub fn count(&self) -> DbiResult<u64> {
        let options = EstimatedDocumentCountOptions::builder()
            .max_time(self.link.limit)
            .build();
        self.call(|c| async move { c.estimated_document_count(options).await })
    }

    pub fn insert_one(&self, document: Document) -> DbiResult<InsertOneResult> {
        self.call(|c| async move { c.insert_one(document, None).await })
    }

    pub fn update_one(
        &self,
        filter: Document,
        update: Document,
        options: impl Into<Option<UpdateOptions>>,
    ) -> DbiResult<UpdateResult> {
        let options = options.into();
        self.call(|c| async move { c.update_one(filter, update, options).await })
    }

    pub fn replace_one(
        &self,
        filter: Document,
        replacement: Document,
        options: impl Into<Option<ReplaceOptions>>,
    ) -> DbiResult<UpdateResult> {
        let options = options.into();
        self.call(|c| async move { c.replace_one(filter, replacement, options).await })
    }

    /// Add one to the number `field` of the document `id`, which is made if needed, and give
    /// the new number, which is above `used` too. No two calls get the same.
    pub fn next_number(&self, id: &str, field: &str, used: i64) -> DbiResult<i64> {
        let (this, raise) = (doc! { "_id": id }, doc! { "$max": { field: used } });
        let upsert = UpdateOptions::builder().upsert(true).build();
        self.update_one(this, raise, upsert)?;
        let options = FindOneAndUpdateOptions::builder()
            .upsert(true)
            .return_document(ReturnDocument::After)
            .build();
        let (id, add) = (doc! { "_id": id }, doc! { "$inc": { field: 1_i64 } });
        let found = self.call(|c| async move { c.find_one_and_update(id, add, options).await })?;
        found
            .and_then(|d| d.get_i64(field).ok())
            .ok_or_else(|| DbiError::ParseError(format!("no number {field}")))
    }

    pub fn delete_one(&self, filter: Document) -> DbiResult<DeleteResult> {
        self.call(|c| async move { c.delete_one(filter, None).await })
    }

    pub fn create_index(&self, keys: Document) -> DbiResult<()> {
        self.index(IndexModel::builder().keys(keys).build())
    }

    /// Have the server remove each document `after` the date in its `field`.
    pub fn expire(&self, field: &str, after: Duration) -> DbiResult<()> {
        let options = IndexOptions::builder().expire_after(after).build();
        let index = IndexModel::builder().keys(doc! { field: 1 });
        self.index(index.options(options).build())
    }

    fn index(&self, index: IndexModel) -> DbiResult<()> {
        self.call(|c| async move { c.create_index(index, None).await.map(|_| ()) })
    }
}

/// What [`Collection::find`] found. An error of the store is the last item; a document that
/// cannot be read is not.
pub struct Documents {
    cursor: Option<mongodb::Cursor<Document>>,
    link: Arc<Link>,
    number: u64,
}

impl Iterator for Documents {
    type Item = DbiResult<Document>;

    fn next(&mut self) -> Option<Self::Item> {
        let cursor = self.cursor.as_mut()?;
        let more = self
            .link
            .wait(self.number, self.link.limit, cursor.advance());
        match more {
            Ok(true) => Some(cursor.deserialize_current().map_err(DbiError::from)),
            Ok(false) => {
                self.cursor = None;
                None
            }
            Err(e) => {
                self.cursor = None;
                Some(Err(e))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake_mongo::FakeMongo;

    fn all(c: &Collection) -> DbiResult<Vec<Document>> {
        c.find(doc! {})?.collect()
    }

    #[test]
    fn the_limit_of_a_call_is_a_setting_of_the_uri() {
        let limit = |uri| call_limit(uri).unwrap().as_millis();
        assert_eq!(limit("mongodb://h/nextgcore"), 2000);
        assert_eq!(limit("mongodb://h/?serverSelectionTimeoutMS=9000"), 10_000);
        assert_eq!(limit("mongodb://h/?socketTimeoutMS=700"), 700);
        assert_eq!(limit("mongodb://h/?socketTimeoutMS=0"), 2000);
    }

    /// A store that takes the connection and then does not answer: every call ends, and
    /// the calls after it work again.
    #[test]
    fn each_call_to_a_silent_store_ends_2930() {
        let server = FakeMongo::start(|command| {
            (command.contains_key("find")).then(|| {
                doc! { "ok": 1, "cursor": {
                "id": 0_i64, "ns": "nextgcore.c", "firstBatch": [{ "_id": 7 }] } }
            })
        });
        let store = Store::connect(&server.uri("socketTimeoutMS=300")).unwrap();
        let c = store.collection("c");
        assert_eq!(all(&c).unwrap(), [doc! { "_id": 7 }]);

        server.be_silent(true);
        let calls: [(&str, &dyn Fn() -> DbiResult<()>); 8] = [
            ("find_one", &|| c.find_one(doc! {}, None).map(drop)),
            ("find", &|| c.find(doc! {}).map(drop)),
            ("count", &|| c.count().map(drop)),
            ("insert", &|| c.insert_one(doc! {}).map(drop)),
            ("update", &|| {
                c.update_one(doc! {}, doc! { "$set": { "a": 1 } }, None)
                    .map(drop)
            }),
            ("replace", &|| {
                c.replace_one(doc! {}, doc! { "a": 1 }, None).map(drop)
            }),
            ("delete", &|| c.delete_one(doc! {}).map(drop)),
            ("create_index", &|| c.create_index(doc! { "a": 1 })),
        ];
        for (name, call) in calls {
            let started = Instant::now();
            let result = call();
            assert!(
                matches!(result, Err(DbiError::Timeout(_))),
                "{name}: {result:?}"
            );
            assert!(started.elapsed() < Duration::from_secs(2), "{name}");
        }
        server.be_silent(false);
        assert_eq!(all(&c).unwrap(), [doc! { "_id": 7 }]);
    }

    /// A cursor whose batches each come after 200 ms: with a limit of 500 ms all 8 are read.
    /// When the server stops in between, the reader gets an error, not a short list.
    #[test]
    fn a_long_read_has_the_limit_per_batch_2930() {
        let server = FakeMongo::start(|command| {
            let at = match command.get_i64("getMore") {
                Ok(at) => at,
                Err(_) if command.contains_key("find") => 0,
                Err(_) => return None,
            };
            let batch = if at == 0 { "firstBatch" } else { "nextBatch" };
            let next = if at == 7 { 0 } else { at + 1 };
            Some(doc! { "ok": 1, "cursor": {
            "id": next, "ns": "nextgcore.c", batch: [{ "_id": at }] } })
        });
        let store = Store::connect(&server.uri("socketTimeoutMS=500")).unwrap();
        let c = store.collection("c");
        server.answer_after(Duration::from_millis(200));
        let started = Instant::now();
        assert_eq!(all(&c).unwrap().len(), 8);
        assert!(started.elapsed() > Duration::from_millis(1500));

        server.answer_after(Duration::ZERO);
        let mut documents = c.find(doc! {}).unwrap();
        assert!(documents.next().unwrap().is_ok());
        server.be_silent(true);
        assert!(matches!(documents.next(), Some(Err(DbiError::Timeout(_)))));
        assert!(documents.next().is_none());
    }

    /// The server does the write and answers too late: the caller learns that it does not
    /// know the result, and the next call is not disturbed by the late answer.
    #[test]
    fn a_late_answer_is_not_taken_for_the_next_call_2930() {
        let server = FakeMongo::start(|command| {
            let n = if command.contains_key("delete") { 5 } else { 1 };
            Some(doc! { "ok": 1, "n": n, "nModified": n })
        });
        let store = Store::connect(&server.uri("socketTimeoutMS=300")).unwrap();
        let c = store.collection("c");
        server.answer_after(Duration::from_millis(500));
        let late = c.delete_one(doc! {});
        assert!(matches!(late, Err(DbiError::Timeout(_))), "{late:?}");
        assert!(late.unwrap_err().to_string().contains("may have been done"));
        server.answer_after(Duration::ZERO);
        let next = c.update_one(doc! {}, doc! { "$set": { "a": 1 } }, None);
        assert_eq!(next.unwrap().matched_count, 1);
        let done: Vec<_> = server.commands();
        assert!(done.iter().any(|c| c.contains_key("delete")));
    }

    /// A server that takes the connection and says nothing at all.
    #[test]
    fn a_connect_to_a_silent_server_ends_2930() {
        let server = FakeMongo::start(|_| None);
        server.be_dead();
        let started = Instant::now();
        assert!(Store::connect(&server.uri("")).is_err());
        assert!(started.elapsed() < Duration::from_secs(4));
    }

    /// With a store that hangs, blocking work that needs no database gets a thread, and
    /// each call ends.
    #[tokio::test]
    async fn a_silent_store_leaves_threads_for_other_work_2930() {
        let server = FakeMongo::start(|_| None);
        let uri = server.uri("socketTimeoutMS=500");
        let store = run_blocking(move || Store::connect(&uri)).await.unwrap();
        server.be_silent(true);
        let calls: Vec<_> = (0..700)
            .map(|_| {
                let c = store.collection("c");
                tokio::spawn(run_blocking(move || c.find_one(doc! {}, None)))
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let started = Instant::now();
        tokio::task::spawn_blocking(|| ()).await.unwrap();
        assert!(started.elapsed() < Duration::from_millis(300));
        for call in calls {
            assert!(matches!(
                call.await.unwrap(),
                Err(DbiError::Timeout(_) | DbiError::Busy | DbiError::MongoDb(_))
            ));
        }
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    /// 300 calls at once wait while the store hangs, three times. As soon as it answers
    /// again, the next call works, and the connections of the clients before are closed.
    #[test]
    fn the_first_call_after_a_hang_works_2930() {
        let server = FakeMongo::start(|_| None);
        let store = Store::connect(&server.uri("socketTimeoutMS=300")).unwrap();
        let c = store.collection("c");
        for _ in 0..3 {
            server.be_silent(true);
            std::thread::scope(|s| {
                for _ in 0..300 {
                    s.spawn(|| c.delete_one(doc! {}).unwrap_err());
                }
            });
            server.be_silent(false);
            assert_eq!(c.delete_one(doc! {}).unwrap().deleted_count, 1);
        }
        // The driver's monitors see their end when they wake up, every 10 s.
        let until = Instant::now() + Duration::from_secs(20);
        while server.connections() > 4 {
            assert!(Instant::now() < until, "{} open", server.connections());
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    /// The server is gone, not only silent: the driver itself waits for one and gives up. That
    /// works on a thread without a tokio runtime, as the UE context writer of the AMF is one,
    /// and the call after it finds the server again.
    #[test]
    fn a_plain_thread_waits_for_a_server_that_is_gone_2930() {
        let server = FakeMongo::start(|_| None);
        let uri = server.uri("serverSelectionTimeoutMS=300&socketTimeoutMS=3000");
        let store = Store::connect(&uri).unwrap();
        let c = store.collection("c");
        assert!(tokio::runtime::Handle::try_current().is_err());
        server.go(true);
        for n in 0..3 {
            let started = Instant::now();
            let gone = c.delete_one(doc! {}).unwrap_err();
            // The first may still have a connection.
            let selection = gone.to_string().contains("Server selection timeout");
            assert!(selection || n == 0, "{gone}");
            assert!(started.elapsed() < Duration::from_secs(2));
        }
        server.go(false);
        let until = Instant::now() + Duration::from_secs(15);
        while c.delete_one(doc! {}).is_err() {
            assert!(Instant::now() < until, "the server is back");
        }
    }
}
