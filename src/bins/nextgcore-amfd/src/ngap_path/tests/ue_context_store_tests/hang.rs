//! #3164: a store that takes the connection and then answers late or never.

use super::super::super::ue_context_store::{open_uri, MongoBackend};
use super::super::super::ue_context_takeover::MAX_HELD_MESSAGES;
use super::super::super::ue_context_writer::UeContextWriter;
use super::*;
use nextgcore_dbi::fake_mongo::FakeMongo;
use nextgcore_dbi::mongodb::bson::{doc, from_bson, to_bson, Bson, Document};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

pub(super) const LIMITS: &str = "serverSelectionTimeoutMS=300&socketTimeoutMS=300";
const HERE: &str = "00000000-0000-4000-8000-000000003164";

/// What a MongoDB does with the commands of the AMF.
#[derive(Default)]
pub(super) struct Documents(pub(super) Mutex<BTreeMap<String, Document>>, AtomicI64);

fn at<'a>(document: &'a Document, path: &str) -> Option<&'a Bson> {
    match path.split_once('.') {
        Some((first, rest)) => at(document.get_document(first).ok()?, rest),
        None => document.get(path),
    }
}

fn matches(document: &Document, query: &Document) -> bool {
    query.iter().all(|(path, wanted)| {
        if path == "$or" {
            let any = wanted.as_array().expect("$or");
            return any
                .iter()
                .any(|q| matches(document, q.as_document().expect("a query")));
        }
        let held = at(document, path).filter(|h| **h != Bson::Null);
        if *wanted == Bson::Null {
            return held.is_none();
        }
        let Some(condition) = wanted.as_document() else {
            let number = |b: &Bson| b.as_i64().or(b.as_i32().map(i64::from));
            return held.is_some_and(|h| {
                h == wanted || (number(h).is_some() && number(h) == number(wanted))
            });
        };
        let (operator, value) = condition.iter().next().expect("an operator");
        match operator.as_str() {
            "$ne" if *value == Bson::Null => held.is_some(),
            "$ne" => held != Some(value),
            "$lt" => held
                .and_then(Bson::as_i64)
                .is_some_and(|h| h < value.as_i64().unwrap()),
            other => panic!("operator {other}"),
        }
    })
}

/// The answers a starting AMF needs from a store without documents.
fn a_run_number(command: &Document) -> Option<Document> {
    Documents::default().run(command)
}

/// Whether `command` raises the counter of the runs.
pub(super) fn raises_runs(command: &Document) -> bool {
    command.get_str("update") == Ok("amf_ue_context_runs")
}

impl Documents {
    pub(super) fn with(rec: &StoredUeContext) -> Arc<Self> {
        let documents = Self::default();
        documents.0.lock().unwrap().insert(
            rec.supi.clone(),
            doc! {
                "_id": &rec.supi, "amf_instance_id": &rec.amf_instance_id,
                "record": to_bson(rec).unwrap(),
            },
        );
        Arc::new(documents)
    }

    /// The document of `supi` that is no tombstone.
    pub(super) fn get(&self, supi: &str) -> Option<Document> {
        let held = self.0.lock().unwrap().get(supi).cloned();
        held.filter(|d| d.contains_key("record"))
    }

    fn owner(&self, supi: &str) -> Option<String> {
        Some(self.get(supi)?.get_str("amf_instance_id").ok()?.to_string())
    }

    pub(super) fn run(&self, command: &Document) -> Option<Document> {
        if command.contains_key("findAndModify") {
            let last = self.1.fetch_add(1, Ordering::SeqCst) + 1;
            return Some(doc! { "ok": 1, "value": { "_id": "runs", "last": last } });
        }
        if raises_runs(command) {
            let update = command.get_array("updates").unwrap()[0].as_document();
            let raise = update.unwrap().get_document("u").unwrap();
            let used = raise.get_document("$max").unwrap().get_i64("last").unwrap();
            self.1.fetch_max(used, Ordering::SeqCst);
            return Some(doc! { "ok": 1, "n": 1, "nModified": 1 });
        }
        let mut documents = self.0.lock().unwrap();
        let first = |of: &str| {
            let all = command.get_array(of).ok()?;
            all.first()?.as_document().cloned()
        };
        if command.contains_key("find") {
            let filter = command.get_document("filter").unwrap();
            let mut found: Vec<Document> = documents.values().cloned().collect();
            found.retain(|d| matches(d, filter));
            if let Ok(sort) = command.get_document("sort") {
                assert_eq!(*sort, doc! { "run": -1 });
                found.sort_by_key(|d| std::cmp::Reverse(d.get_i64("run").ok()));
            }
            if command.contains_key("limit") {
                found.truncate(1);
            }
            return Some(doc! { "ok": 1, "cursor": {
            "id": 0_i64, "ns": "nextgcore.amf_ue_contexts", "firstBatch": found } });
        }
        if let Some(delete) = first("deletes") {
            let query = delete.get_document("q").unwrap();
            let before = documents.len();
            documents.retain(|_, d| !matches(d, query));
            let n = i32::try_from(before - documents.len()).unwrap();
            return Some(doc! { "ok": 1, "n": n });
        }
        let update = first("updates")?;
        let (query, new) = (update.get_document("q"), update.get_document("u"));
        let (query, new) = (query.unwrap(), new.unwrap());
        let id = query.get_str("_id").unwrap().to_string();
        match documents.get_mut(&id) {
            Some(held) if matches(held, query) => {
                if let Ok(set) = new.get_document("$set") {
                    for (path, value) in set {
                        match path.strip_prefix("record.") {
                            Some(field) => held
                                .get_document_mut("record")
                                .unwrap()
                                .insert(field, value),
                            None => held.insert(path, value),
                        };
                    }
                } else if let Ok(add) = new.get_document("$inc") {
                    held.extend(add.clone());
                } else {
                    *held = new.clone();
                }
                Some(doc! { "ok": 1, "n": 1, "nModified": 1 })
            }
            Some(_) if update.get_bool("upsert") == Ok(true) => Some(doc! {
                "ok": 1, "n": 0, "nModified": 0,
                "writeErrors": [{ "index": 0, "code": 11000, "errmsg": "duplicate key" }],
            }),
            None if update.get_bool("upsert") == Ok(true) => {
                documents.insert(id.clone(), new.clone());
                Some(doc! { "ok": 1, "n": 1, "nModified": 0,
                "upserted": [{ "index": 0, "_id": id }] })
            }
            _ => Some(doc! { "ok": 1, "n": 0, "nModified": 0 }),
        }
    }
}

/// The record of a UE a failed AMF served, that UE's context, and a peer of the AMF set.
async fn a_record(n: u32, supi: &str) -> (StoredUeContext, UeNasContext, NgapServer) {
    crate::context::amf_context_init(64, 1024, 4096);
    let (backend, original, peer) =
        ue_of_a_failed_amf(u64::from(n), n, supi, "ref-3164", 9, false).await;
    (backend.get(supi).unwrap(), original, peer)
}

fn service_reject_9(sent: &(u64, u16, Vec<u8>)) -> bool {
    matches!(
        super::super::handler_tests::decode_sent(&sent.2),
        super::super::handler_tests::Sent::DownlinkNas { nas_pdu, .. }
            if nas_pdu[..] == [0x7E, 0x00, 0x4D, 0x09]
    )
}

/// Whatever the store stops answering at, the start-up goes on in a few seconds, and the
/// AMF answers a UE of its set.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_startup_goes_on_when_the_store_stops_answering_3164() {
    let (_, original, _) = a_record(0x3164_0001, "imsi-001010000316401").await;
    for stops_at in ["ping", "createIndexes", "findAndModify", "find"] {
        let store = FakeMongo::start(move |command| {
            if command.contains_key(stops_at) {
                std::thread::sleep(Duration::from_secs(60));
            }
            a_run_number(command)
        });
        if stops_at == "ping" {
            store.be_silent(true);
        }
        let mut server = set_peer_server(&Arc::default()).await;
        server.ue_context_store = None;
        server.sent_ngap = Some(Vec::new());
        let started = Instant::now();
        open_uri(&mut server, store.uri(LIMITS)).await;
        let took = started.elapsed();
        assert!(took < Duration::from_secs(4), "{stops_at}: {took:?}");

        let count = original.amf_ue.ul_count + 1;
        let nas = protected_idle_service_request(&original.amf_ue, 0x3164_0001, count);
        let message = service_request_initial_ue(nas);
        server.handle_initial_ue_message(1, &message).await.unwrap();
        settle_offloaded_sbi(&mut server).await;
        let sent = server.sent_ngap.take().unwrap();
        assert!(sent.iter().any(service_reject_9), "{stops_at}");
    }
}

/// The store hangs while the AMF runs. Every Initial UE Message of a UE of the set gets an
/// answer: the first ones after the time limit, those over the limit per UE at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_of_the_set_gets_an_answer_from_a_hanging_store_3164() {
    let (_, original, mut peer) = a_record(0x3164_0002, "imsi-001010000316402").await;
    let store = FakeMongo::start(a_run_number);
    let uri = store.uri(LIMITS);
    let backend = tokio::task::spawn_blocking(move || MongoBackend::connect(&uri).unwrap());
    peer.attach_ue_context_store(Arc::new(backend.await.unwrap()));
    store.be_silent(true);
    peer.sent_ngap = Some(Vec::new());
    let count = original.amf_ue.ul_count + 1;
    let nas = protected_idle_service_request(&original.amf_ue, 0x3164_0002, count);
    let message = service_request_initial_ue(nas);
    for _ in 0..MAX_HELD_MESSAGES + 3 {
        peer.handle_initial_ue_message(1, &message).await.unwrap();
    }
    let held: usize = peer.pending_takeovers.values().map(Vec::len).sum();
    assert_eq!(held, MAX_HELD_MESSAGES);
    let answered = peer.sent_ngap.as_ref().unwrap().len();
    assert_eq!(answered, 3, "those over the limit have their answer");

    let started = Instant::now();
    settle_offloaded_sbi(&mut peer).await;
    assert!(started.elapsed() < Duration::from_secs(4));
    assert!(peer.pending_takeovers.is_empty());
    let sent = peer.sent_ngap.take().unwrap();
    assert_eq!(sent.len(), MAX_HELD_MESSAGES + 3);
    assert!(sent.iter().all(service_reject_9));
}

/// The claim is done, but its answer comes too late: the AMF reads the owner, and the UE is
/// taken over. A claim that is not done yet is reported as failed, and the sweep deletes
/// the record in case it is done later.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_claim_without_an_answer_is_read_again_3164() {
    let (supi, n) = ("imsi-001010000316403", 0x3164_0003);
    let (rec, _, mut peer) = a_record(n, supi).await;
    let s_tmsi = (rec.guti.amf_set_id, rec.guti.amf_pointer, n);
    let done = Arc::new(AtomicBool::new(true));
    let documents = Documents::with(&rec);
    let (held, does) = (Arc::clone(&documents), Arc::clone(&done));
    let store = FakeMongo::start(move |command| {
        let claims = command.contains_key("updates") && !raises_runs(command);
        if claims && !does.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_secs(60));
        }
        let answer = held.run(command);
        if claims {
            std::thread::sleep(Duration::from_millis(600));
        }
        answer
    });
    let uri = store.uri(LIMITS);
    let backend = tokio::task::spawn_blocking(move || MongoBackend::connect(&uri).unwrap());
    let backend = Arc::new(backend.await.unwrap());
    let claim = |to: &'static str| {
        let backend = Arc::clone(&backend);
        tokio::task::spawn_blocking(move || backend.take_over(s_tmsi, to, &|_| true))
    };
    let taken = claim(HERE).await.unwrap().expect("claimed").expect("found");
    assert_eq!(taken.amf_instance_id, HERE);
    assert_eq!(documents.owner(supi).as_deref(), Some(HERE));
    assert!(backend.take_unsure().is_empty());

    done.store(false, Ordering::SeqCst);
    let instance: &'static str = peer.amf_instance().leak();
    claim(instance).await.unwrap().expect_err("not known");
    assert_eq!(documents.owner(supi).as_deref(), Some(HERE));
    // It is done later.
    done.store(true, Ordering::SeqCst);
    let late = Documents::with(&StoredUeContext {
        amf_instance_id: instance.to_string(),
        ..rec
    });
    *documents.0.lock().unwrap() = std::mem::take(&mut *late.0.lock().unwrap());
    peer.attach_ue_context_store(Arc::clone(&backend) as Arc<dyn UeContextBackend>);
    store_now(&mut peer).await;
    assert!(documents.get(supi).is_none(), "the next AMF can store it");
}

/// The counter of the runs is lost, the documents are not: the next process still replaces
/// what the ones before wrote.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lost_run_counter_does_not_go_back_3164() {
    let supi = "imsi-001010000316499";
    let (mut rec, _, _) = a_record(0x3164_0099, supi).await;
    rec.amf_instance_id = HERE.to_string();
    let documents = Documents::with(&rec);
    {
        let mut held = documents.0.lock().unwrap();
        let seventh = doc! { "run": 7_i64, "seq": 40_i64 };
        held.get_mut(supi).unwrap().extend(seventh);
        // Of another UE, whose run is lower, and one without a number.
        held.insert("a".into(), doc! { "_id": "a", "run": 3_i64 });
        held.insert("b".into(), doc! { "_id": "b" });
    }
    let does = Arc::clone(&documents);
    let store = FakeMongo::start(move |command| does.run(command));
    let uri = store.uri(LIMITS);
    let connect = move || {
        let backend = MongoBackend::connect(&uri).unwrap();
        rec.security.dl_count = 700;
        assert_eq!(backend.put(&rec), Ok(Written::Stored));
        let loaded = backend.load(HERE).unwrap();
        assert_eq!(loaded[0].security.dl_count, 700, "it is stored");
    };
    tokio::task::spawn_blocking(connect).await.unwrap();
    assert_eq!(documents.get(supi).unwrap().get_i64("run"), Ok(8));
}

/// The error of a store whose URI is malformed goes to the log, and holds no part of the
/// password.
#[test]
fn no_error_of_the_store_holds_its_password_3164() {
    for uri in ["mongodb://u:pw1/pw2@h", "mongodb://u:12/pw2@h"] {
        let e = MongoBackend::connect(uri).err().expect("malformed");
        assert!(!e.contains("pw") && !e.contains("12"), "{e}");
        let e = nextgcore_dbi::Store::connect(uri).unwrap_err();
        assert!(matches!(e, nextgcore_dbi::DbiError::InvalidDbUri), "{e:?}");
    }
}

/// A write that got no answer is done after newer ones: it changes nothing. So a restart
/// does not restore old NAS COUNTs, and a UE that came back is not deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_done_late_does_not_replace_a_newer_one_3164() {
    let supi = "imsi-001010000316404";
    let (mut rec, _, _) = a_record(0x3164_0004, supi).await;
    rec.amf_instance_id = HERE.to_string();
    let documents = Arc::new(Documents::default());
    let held = Arc::clone(&documents);
    let store = FakeMongo::start(move |command| held.run(command));
    let uri = store.uri(LIMITS);
    let (one, two) = (rec.clone(), rec.clone());
    tokio::task::spawn_blocking(move || {
        let backend = long_connected(&uri);
        for (n, mut rec) in [one, two].into_iter().enumerate() {
            rec.security.dl_count = 100 * (n as u32 + 1);
            assert_eq!(backend.put(&rec), Ok(Written::Stored));
            backend.delete(&rec.supi, "another").unwrap();
        }
        // The next process of this AMF replaces it, and the one before, if it still runs,
        // changes nothing after that.
        let next = MongoBackend::connect(&uri).unwrap();
        rec.security.dl_count = 300;
        assert_eq!(next.put(&rec), Ok(Written::Stored));
        rec.security.dl_count = 200;
        assert_eq!(backend.put(&rec), Ok(Written::Stored));
        backend.delete(&rec.supi, HERE).unwrap();
        let loaded = next.load(HERE).unwrap();
        assert_eq!(loaded[0].security.dl_count, 300);
        next.delete(&rec.supi, HERE).unwrap();
    })
    .await
    .unwrap();
    assert!(documents.get(supi).is_none());
    documents.0.lock().unwrap().clear();

    let writes: Vec<_> = store
        .commands()
        .into_iter()
        .filter(|c| c.contains_key("updates") || c.contains_key("deletes"))
        .filter(|c| !raises_runs(c))
        .collect();
    let count = || {
        let record = documents.get(supi).unwrap();
        at(&record, "record.security.dl_count").and_then(Bson::as_i64)
    };
    let newer = &writes[2];
    documents.run(newer);
    assert_eq!(count(), Some(200));
    let late = documents.run(&writes[0]).unwrap();
    assert!(late.contains_key("writeErrors"), "{late}");
    assert_eq!(count(), Some(200));
    let mut late_delete = writes[1].clone();
    let deletes = late_delete.get_array_mut("deletes").unwrap();
    let query = deletes[0].as_document_mut().unwrap();
    query
        .get_document_mut("q")
        .unwrap()
        .insert("amf_instance_id", HERE);
    documents.run(&late_delete);
    assert_eq!(count(), Some(200), "the UE came back after this delete");
}

/// A backend that waits for `open` at each write.
#[derive(Default)]
pub(super) struct Gate {
    pub(super) inner: MemoryBackend,
    pub(super) open: AtomicBool,
}

impl Gate {
    fn wait(&self) {
        while !self.open.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

impl UeContextBackend for Gate {
    fn claim(&self, rec: &StoredUeContext) -> Result<(), String> {
        self.wait();
        self.inner.claim(rec)
    }
    fn put(&self, rec: &StoredUeContext) -> Result<Written, String> {
        self.wait();
        self.inner.put(rec)
    }
    fn delete(&self, supi: &str, amf_instance_id: &str) -> Result<(), String> {
        self.wait();
        self.inner.delete(supi, amf_instance_id)
    }
    fn owner(&self, supi: &str) -> Result<Option<String>, String> {
        self.inner.owner(supi)
    }
    fn load(&self, amf_instance_id: &str) -> Result<Vec<StoredUeContext>, String> {
        self.inner.load(amf_instance_id)
    }
    fn take_over(
        &self,
        s_tmsi: super::super::super::ue_context_store::STmsi,
        to_instance: &str,
        verifies: &dyn Fn(&StoredUeContext) -> bool,
    ) -> Result<Option<StoredUeContext>, String> {
        self.inner.take_over(s_tmsi, to_instance, verifies)
    }
}

/// While a write hangs, the queue has one operation per UE, and it is the last one.
#[tokio::test]
async fn the_write_queue_has_one_operation_per_ue_3164() {
    let (rec, _, _) = a_record(0x3164_0005, "imsi-001010000316405").await;
    let gate = Arc::new(Gate::default());
    let writer = UeContextWriter::spawn(Arc::clone(&gate) as Arc<dyn UeContextBackend>);
    let of = |ue: u32| format!("imsi-00101000031651{ue}");
    for change in 0..500 {
        for ue in 0..10 {
            let mut rec = rec.clone();
            rec.supi = of(ue);
            rec.security.dl_count = change;
            writer.put(rec);
        }
    }
    writer.delete(&of(9), &rec.amf_instance_id);
    // The writer has one of them in its hands.
    let waiting = writer.waiting();
    assert!((9..=11).contains(&waiting), "{waiting}");
    let flushed = writer.flush();
    gate.open.store(true, Ordering::SeqCst);
    flushed.await.expect("flushed");
    for ue in 0..9 {
        let stored = gate.inner.get(&of(ue)).expect("stored");
        assert_eq!(stored.security.dl_count, 499);
    }
    assert!(gate.inner.get(&of(9)).is_none());
}

/// A MongoDB that does not answer the writes for `supi` that it `holds_back`, and does them
/// later.
#[derive(Default)]
struct Slow {
    supi: &'static str,
    documents: Documents,
    holds_back: AtomicBool,
    late: Mutex<Vec<Document>>,
}

/// Whether `command` writes the document of `supi`.
fn names(command: &Document, supi: &str) -> bool {
    ["updates", "deletes"].iter().any(|writes| {
        let first = command.get_array(writes).ok().and_then(|w| w.first());
        let query = first.and_then(Bson::as_document);
        query.is_some_and(|w| at(w, "q._id") == Some(&Bson::from(supi)))
    })
}

impl Slow {
    fn start(supi: &'static str) -> (Arc<Self>, FakeMongo) {
        let slow = Arc::new(Self {
            supi,
            ..Self::default()
        });
        let of = Arc::clone(&slow);
        let store = FakeMongo::start(move |command| {
            if names(command, of.supi) && of.holds_back.load(Ordering::SeqCst) {
                of.late.lock().unwrap().push(command.clone());
                std::thread::sleep(Duration::from_secs(5));
                return None;
            }
            of.documents.run(command)
        });
        (slow, store)
    }

    fn holds_back(&self, writes: bool) {
        self.holds_back.store(writes, Ordering::SeqCst);
    }

    /// Do the writes that got no answer, now.
    fn catches_up(&self) {
        let late = std::mem::take(&mut *self.late.lock().unwrap());
        assert!(!late.is_empty());
        for write in &late {
            self.documents.run(write);
        }
    }
}

/// An AMF that connected some time ago.
fn long_connected(uri: &str) -> MongoBackend {
    let mut backend = MongoBackend::connect(uri).unwrap();
    backend.runs_for_long();
    backend
}

const THERE: &str = "00000000-0000-4000-8000-000000003165";

/// A write gets no answer, the UE deregisters, and then the store does the write: the UE does
/// not come back, whoever stored or deleted it meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_write_does_not_bring_a_deleted_ue_back_3164() {
    let supi = "imsi-001010000316406";
    let (mut rec, _, _) = a_record(0x3164_0006, supi).await;
    rec.amf_instance_id = HERE.to_string();
    let mut theirs = rec.clone();
    theirs.amf_instance_id = THERE.to_string();
    let s_tmsi = (rec.guti.amf_set_id, rec.guti.amf_pointer, rec.guti.tmsi);
    tokio::task::spawn_blocking(move || {
        for stored_before in [false, true] {
            for next in ["", "restarted", "ours", "theirs", "theirs, deleted"] {
                let what = format!("{next}, stored before: {stored_before}");
                let (slow, store) = Slow::start(supi);
                let uri = store.uri(LIMITS);
                let (mut here, there) = (long_connected(&uri), long_connected(&uri));
                if stored_before {
                    assert_eq!(here.put(&rec), Ok(Written::Stored));
                }
                slow.holds_back(true);
                assert!(here.put(&rec).is_err());
                slow.holds_back(false);
                if next == "restarted" {
                    here = MongoBackend::connect(&uri).unwrap();
                }
                here.delete(supi, HERE).unwrap();
                assert_eq!(here.owner(supi), Ok(None), "{what}");
                if next == "ours" {
                    assert_eq!(here.put(&rec), Ok(Written::Stored));
                }
                if next.starts_with("theirs") {
                    assert_eq!(there.put(&theirs), Ok(Written::Stored));
                }
                if next.ends_with("deleted") {
                    there.delete(supi, THERE).unwrap();
                }
                slow.catches_up();

                let owner = match next {
                    "ours" => Some(HERE.to_string()),
                    "theirs" => Some(THERE.to_string()),
                    _ => None,
                };
                assert_eq!(there.owner(supi), Ok(owner), "{what}");
                let ours = next == "ours";
                let restored = here.load(HERE).unwrap().len();
                assert_eq!(restored, usize::from(ours), "{what}");
                let taken = there.take_over(s_tmsi, THERE, &|_| true).unwrap();
                assert_eq!(taken.is_some(), ours, "{what}");
                assert_eq!(there.put(&theirs), Ok(Written::Stored), "{what}");
            }
        }
    })
    .await
    .unwrap();
}

/// The same with a UE that another AMF of the set took over from the one with the late write,
/// and with a claim that is done late.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_write_after_a_takeover_changes_nothing_3164() {
    let supi = "imsi-001010000316407";
    let (mut rec, _, _) = a_record(0x3164_0007, supi).await;
    rec.amf_instance_id = HERE.to_string();
    let s_tmsi = (rec.guti.amf_set_id, rec.guti.amf_pointer, rec.guti.tmsi);
    tokio::task::spawn_blocking(move || {
        let (slow, store) = Slow::start(supi);
        let uri = store.uri(LIMITS);
        let (here, there) = (long_connected(&uri), long_connected(&uri));
        assert_eq!(here.put(&rec), Ok(Written::Stored));
        slow.holds_back(true);
        assert!(here.put(&rec).is_err());
        slow.holds_back(false);
        assert!(there.take_over(s_tmsi, THERE, &|_| true).unwrap().is_some());
        there.delete(supi, THERE).unwrap();
        slow.catches_up();
        assert_eq!(there.owner(supi), Ok(None), "the write of the AMF before");

        assert_eq!(here.put(&rec), Ok(Written::Stored));
        slow.holds_back(true);
        assert!(there.take_over(s_tmsi, THERE, &|_| true).is_err());
        slow.holds_back(false);
        for of in there.take_unsure() {
            there.delete(&of, THERE).unwrap();
        }
        slow.catches_up();
        let owner = here.owner(supi).unwrap();
        assert_eq!(owner.as_deref(), Some(HERE), "a claim given up");
        assert_eq!(here.put(&rec), Ok(Written::Stored));
        // Without a late write nothing stays.
        slow.documents.0.lock().unwrap().clear();
        let calm = long_connected(&uri);
        assert_eq!(calm.put(&rec), Ok(Written::Stored));
        calm.delete(supi, HERE).unwrap();
        assert!(slow.documents.0.lock().unwrap().is_empty());
    })
    .await
    .unwrap();
}

/// However a deregistration ends, the AMF deletes the record so that a write that is done after
/// that does not bring the UE back, not here after a restart nor at another AMF of the set.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_end_of_a_registration_leaves_a_late_write_3164() {
    let _sweep = crate::context::REACHABILITY_SWEEP_TEST_LOCK.lock().await;
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    crate::context::amf_context_init(64, 1024, 4096);
    let ends = [
        ("implicit", "imsi-001010000316411"),
        ("T3522", "imsi-001010000316412"),
        ("local", "imsi-001010000316413"),
    ];
    for (id, (end, supi)) in (0x3164_0011_u32..).zip(ends) {
        let (slow, store) = Slow::start(supi);
        let uri = store.uri(LIMITS);
        let connect = || {
            let uri = uri.clone();
            tokio::task::spawn_blocking(move || Arc::new(long_connected(&uri)))
        };
        let mut server = restoring_server().await;
        server.attach_ue_context_store(connect().await.unwrap());
        let ue = u64::from(id);
        seed_registered_ue(&mut server, ue, id, supi, "ref-3164", 9, false);
        slow.holds_back(true);
        store_now(&mut server).await;
        slow.holds_back(false);
        let write = slow.late.lock().unwrap()[0].clone();
        let write = write.get_array("updates").unwrap()[0].as_document();
        let record = at(write.unwrap(), "u.record").unwrap().clone();
        let record: StoredUeContext = from_bson(record).unwrap();
        let instance = server.amf_instance();

        let now = Instant::now();
        match end {
            "implicit" => {
                server.ue_auth_state.with_mut(ue, |s| {
                    s.reachability = Some(Reachability {
                        phase: ReachabilityPhase::ImplicitDeregistration,
                        deadline: now,
                    });
                });
                server.process_reachability_timers().await.unwrap();
                settle_offloaded_sbi(&mut server).await;
            }
            "T3522" => {
                let (retries, _) = NasProcTimer::T3522.config(&server.timer_configs);
                server.ue_auth_state.with_mut(ue, |s| {
                    s.retx = Some(NasRetx {
                        timer: NasProcTimer::T3522,
                        deadline: now,
                        retries,
                        ngap_pdu: Vec::new(),
                        nas: RetxNas::Plain,
                    });
                });
                let _ = server.process_nas_timers().await;
            }
            _ => server.local_deregistration(ue).await.unwrap(),
        }
        assert!(!server.ue_auth_state.contains(ue), "{end}");
        store_now(&mut server).await;
        slow.catches_up();
        assert!(slow.documents.get(supi).is_none(), "{end}");
        let other = connect().await.unwrap();
        let stored = tokio::task::spawn_blocking(move || {
            let restored = other.load(&instance).unwrap();
            assert!(!restored.iter().any(|r| r.supi == supi));
            other.put(&StoredUeContext {
                amf_instance_id: THERE.to_string(),
                ..record
            })
        });
        assert_eq!(stored.await.unwrap(), Ok(Written::Stored), "{end}");
    }
}
