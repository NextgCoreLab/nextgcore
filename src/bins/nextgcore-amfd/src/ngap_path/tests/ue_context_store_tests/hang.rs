//! #3164: a store that takes the connection and then answers late or never.

use super::super::super::ue_context_store::{open_uri, MongoBackend};
use super::super::super::ue_context_takeover::MAX_HELD_MESSAGES;
use super::super::super::ue_context_writer::UeContextWriter;
use super::*;
use nextgcore_dbi::fake_mongo::FakeMongo;
use nextgcore_dbi::mongodb::bson::{doc, to_bson, Bson, Document};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Instant;

const LIMITS: &str = "serverSelectionTimeoutMS=300&socketTimeoutMS=300";
const HERE: &str = "00000000-0000-4000-8000-000000003164";

/// What a MongoDB does with the commands of the AMF.
#[derive(Default)]
struct Documents(Mutex<BTreeMap<String, Document>>);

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
        let held = at(document, path);
        let Some(condition) = wanted.as_document() else {
            let number = |b: &Bson| b.as_i64().or(b.as_i32().map(i64::from));
            return held.is_some_and(|h| {
                h == wanted || (number(h).is_some() && number(h) == number(wanted))
            });
        };
        let (operator, value) = condition.iter().next().expect("an operator");
        match operator.as_str() {
            "$ne" => held != Some(value),
            "$lt" => held.and_then(Bson::as_i64) < value.as_i64() && held.is_some(),
            other => panic!("operator {other}"),
        }
    })
}

impl Documents {
    fn with(rec: &StoredUeContext) -> Arc<Self> {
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

    fn get(&self, supi: &str) -> Option<Document> {
        self.0.lock().unwrap().get(supi).cloned()
    }

    fn owner(&self, supi: &str) -> Option<String> {
        Some(self.get(supi)?.get_str("amf_instance_id").ok()?.to_string())
    }

    fn run(&self, command: &Document) -> Option<Document> {
        let mut documents = self.0.lock().unwrap();
        let first = |of: &str| {
            let all = command.get_array(of).ok()?;
            all.first()?.as_document().cloned()
        };
        if command.contains_key("find") {
            let filter = command.get_document("filter").unwrap();
            let found: Vec<Bson> = documents
                .values()
                .filter(|d| matches(d, filter))
                .map(|d| Bson::Document(d.clone()))
                .collect();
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
                match new.get_document("$set") {
                    Ok(set) => {
                        let owner = set.get_str("amf_instance_id").unwrap();
                        held.insert("amf_instance_id", owner);
                        held.get_document_mut("record")
                            .unwrap()
                            .insert("amf_instance_id", owner);
                    }
                    Err(_) => *held = new.clone(),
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
    for stops_at in ["ping", "createIndexes", "find"] {
        let store = FakeMongo::start(move |command| {
            if command.contains_key(stops_at) {
                std::thread::sleep(Duration::from_secs(60));
            }
            None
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
    let store = FakeMongo::start(|_| None);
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
        let claims = command.contains_key("update");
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
        tokio::task::spawn_blocking(move || backend.take_over(s_tmsi, to))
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
    let late = Documents::with(&StoredUeContext {
        amf_instance_id: instance.to_string(),
        ..rec
    });
    *documents.0.lock().unwrap() = std::mem::take(&mut *late.0.lock().unwrap());
    peer.attach_ue_context_store(Arc::clone(&backend) as Arc<dyn UeContextBackend>);
    store_now(&mut peer).await;
    assert!(documents.get(supi).is_none(), "the next AMF can store it");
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
        let backend = MongoBackend::connect(&uri).unwrap();
        for (n, mut rec) in [one, two].into_iter().enumerate() {
            rec.security.dl_count = 100 * (n as u32 + 1);
            assert_eq!(backend.put(&rec), Ok(Written::Stored));
            backend.delete(&rec.supi, "another").unwrap();
        }
        // The same process deletes what it wrote, and a new one replaces it.
        assert_eq!(
            MongoBackend::connect(&uri).unwrap().put(&rec),
            Ok(Written::Stored)
        );
        assert_eq!(backend.put(&rec), Ok(Written::Stored));
        backend.delete(&rec.supi, HERE).unwrap();
    })
    .await
    .unwrap();
    assert!(documents.get(supi).is_none());

    let writes: Vec<_> = store
        .commands()
        .into_iter()
        .filter(|c| c.contains_key("update") || c.contains_key("delete"))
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
struct Gate {
    inner: MemoryBackend,
    open: AtomicBool,
}

impl Gate {
    fn wait(&self) {
        while !self.open.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

impl UeContextBackend for Gate {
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
    ) -> Result<Option<StoredUeContext>, String> {
        self.inner.take_over(s_tmsi, to_instance)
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
