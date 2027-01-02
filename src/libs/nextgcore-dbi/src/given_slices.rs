//! The subscribed slices of each subscriber as a UDR gave them last, with the mark of a change
//! that the UE has not acknowledged (#3971).
//!
//! They are in a collection of their own: a record that is replaced as a whole, as provisioning
//! tools do, would lose them just when the slices change. There is one small document for each
//! subscriber whose slices were read, with the SUPI as its `_id`.

use mongodb::bson::{doc, Bson, Document};
use mongodb::options::UpdateOptions;

use crate::mongoc::{nextgcore_mongoc, DbiError, DbiResult};
use crate::store::Collection;

pub const COLLECTION: &str = "given_slices";

/// The document of a subscriber.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GivenSlices {
    /// The slices, as JSON text.
    pub nssai: String,
    /// When they changed last, in seconds since 1970, if they did.
    pub changed_at: Option<i64>,
    /// The UE has not acknowledged that change.
    pub is_open: bool,
    /// The last `NssaiAckData` (TS 29.505), as JSON text.
    pub ack: Option<String>,
}

impl GivenSlices {
    fn of(document: &Document) -> Self {
        let text = |name| document.get_str(name).ok().map(String::from);
        Self {
            nssai: text("nssai").unwrap_or_default(),
            changed_at: document.get_i64("changed_at").ok(),
            is_open: document.get_bool("is_open").unwrap_or(false),
            ack: text("ack"),
        }
    }

    fn document(&self) -> Document {
        doc! {
            "nssai": &self.nssai,
            "changed_at": self.changed_at,
            "is_open": self.is_open,
            "ack": self.ack.as_deref(),
        }
    }
}

pub(crate) fn collection(name: &str) -> DbiResult<Collection> {
    let dbi = nextgcore_mongoc();
    let dbi = dbi.lock().unwrap_or_else(|e| e.into_inner());
    let store = dbi.mongoc.database.as_ref();
    Ok(store.ok_or(DbiError::NotInitialized)?.collection(name))
}

/// The document of `supi`. Blocking, as all of these.
pub fn given_slices(supi: &str) -> DbiResult<Option<GivenSlices>> {
    #[cfg(any(test, feature = "test-helpers"))]
    if let Some(given) = crate::test_store::given_slices(|all| all.get(supi).cloned()) {
        return Ok(given);
    }
    let found = collection(COLLECTION)?.find_one(doc! { "_id": supi }, None)?;
    Ok(found.as_ref().map(GivenSlices::of))
}

/// Put `new` in the place of `old`, which was read before, or of none. `false`, and nothing is
/// written, when another UDR has written it since.
pub fn replace_given_slices(
    supi: &str,
    old: Option<&GivenSlices>,
    new: &GivenSlices,
) -> DbiResult<bool> {
    #[cfg(any(test, feature = "test-helpers"))]
    if let Some(done) = crate::test_store::given_slices(|all| {
        let is_as_read = all.get(supi) == old;
        if is_as_read {
            all.insert(supi.to_string(), new.clone());
            crate::test_store::GIVEN_SLICES_WRITES
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        is_as_read
    }) {
        return Ok(done);
    }
    let old = old.map(GivenSlices::document);
    replace_document(&collection(COLLECTION)?, supi, old, new.document())
}

/// Put `new` in the place of `old` in the document `id`, or of no document. `false`, and nothing
/// is written, when the document is another one by now.
pub(crate) fn replace_document(
    collection: &Collection,
    id: &str,
    old: Option<Document>,
    new: Document,
) -> DbiResult<bool> {
    let mut this = doc! { "_id": id };
    if let Some(old) = old {
        this.extend(old);
        let update = doc! { "$set": new };
        return Ok(collection.update_one(this, update, None)?.matched_count > 0);
    }
    let upsert = UpdateOptions::builder().upsert(true).build();
    let insert = doc! { "$setOnInsert": new };
    match collection.update_one(this, insert, upsert) {
        Ok(result) => Ok(result.upserted_id.is_some_and(|id| id != Bson::Null)),
        Err(e) if is_duplicate(&e) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Two inserted it at the same time.
fn is_duplicate(e: &DbiError) -> bool {
    use mongodb::error::{ErrorKind, WriteFailure};
    let DbiError::MongoDb(e) = e else {
        return false;
    };
    matches!(&*e.kind, ErrorKind::Write(WriteFailure::WriteError(e)) if e.code == 11000)
}

/// Remove the document of `supi`, a subscriber that is gone.
pub fn forget_given_slices(supi: &str) -> DbiResult<()> {
    #[cfg(any(test, feature = "test-helpers"))]
    if crate::test_store::given_slices(|all| all.remove(supi)).is_some() {
        return Ok(());
    }
    collection(COLLECTION)?.delete_one(doc! { "_id": supi })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(
        collection: &Collection,
        supi: &str,
        old: Option<&GivenSlices>,
        new: &GivenSlices,
    ) -> DbiResult<bool> {
        let old = old.map(GivenSlices::document);
        replace_document(collection, supi, old, new.document())
    }

    use crate::fake_mongo::FakeMongo;
    use crate::store::Store;

    fn slices(nssai: &str, changed_at: Option<i64>) -> GivenSlices {
        GivenSlices {
            nssai: nssai.to_string(),
            changed_at,
            is_open: changed_at.is_some(),
            ack: None,
        }
    }

    /// The write names all that was read, and tells whether it was still so.
    #[test]
    fn a_write_is_for_what_was_read_3971() {
        let found = std::sync::Arc::new(std::sync::atomic::AtomicI32::new(1));
        let n = std::sync::Arc::clone(&found);
        let mongo = FakeMongo::start(move |command| {
            command.contains_key("update").then(|| {
                let n = n.load(std::sync::atomic::Ordering::SeqCst);
                doc! { "ok": 1, "n": n, "nModified": n }
            })
        });
        let store = Store::connect(&mongo.uri("")).expect("connects");
        let collection = store.collection(COLLECTION);
        let (old, new) = (slices("a", None), slices("b", Some(7)));
        assert!(write(&collection, "imsi-1", Some(&old), &new).expect("written"));
        found.store(0, std::sync::atomic::Ordering::SeqCst);
        assert!(!write(&collection, "imsi-1", Some(&old), &new).expect("answered"));
        let commands = mongo.commands();
        let updates = commands.iter().filter(|c| c.contains_key("update"));
        assert_eq!(updates.clone().count(), 2);
        for update in updates {
            let update = update.get_array("updates").expect("one")[0].as_document();
            let filter = update.expect("one").get_document("q").expect("a filter");
            let read = doc! {
                "_id": "imsi-1", "nssai": "a", "changed_at": null, "is_open": false, "ack": null,
            };
            assert_eq!(*filter, read);
        }
    }

    /// The same at a real MongoDB, at `NEXTG_TEST_MONGO_URI` when that is set.
    #[test]
    fn of_two_writes_only_one_is_done_3971() {
        let Ok(uri) = std::env::var("NEXTG_TEST_MONGO_URI") else {
            return;
        };
        let store = Store::connect(&uri).expect("connects");
        let collection = store.collection(COLLECTION);
        let supi = "imsi-001019900039718";
        collection.delete_one(doc! { "_id": supi }).expect("empty");
        let all_at_once = |old: Option<&GivenSlices>, new: fn(i64) -> GivenSlices| {
            std::thread::scope(|scope| {
                let writes: Vec<_> = (1..9)
                    .map(|n| {
                        let collection = &collection;
                        scope.spawn(move || write(collection, supi, old, &new(n)))
                    })
                    .collect();
                let done = writes.into_iter().map(|w| w.join().expect("ends"));
                done.filter(|done| *done.as_ref().expect("answered"))
                    .count()
            })
        };
        let read = || {
            let found = collection.find_one(doc! { "_id": supi }, None);
            GivenSlices::of(&found.expect("read").expect("there"))
        };
        assert_eq!(all_at_once(None, |n| slices(&n.to_string(), None)), 1);
        let first = read();
        assert_eq!(first.changed_at, None);
        assert_eq!(all_at_once(Some(&first), |n| slices("x", Some(n))), 1);
        let second = read();
        assert!(second.is_open && second.changed_at.is_some());
        let mut acknowledged = second.clone();
        acknowledged.ack = Some("{}".to_string());
        assert!(!write(&collection, supi, Some(&first), &acknowledged).expect("answered"));
        assert!(write(&collection, supi, Some(&second), &acknowledged).expect("answered"));
        assert_eq!(read(), acknowledged);
        collection.delete_one(doc! { "_id": supi }).expect("empty");
    }
}
