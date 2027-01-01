use super::*;
use crate::messages::Limits;

const SUPI: &str = "imsi-999700000000001";

fn ue(amf: &str) -> UeContext {
    UeContext {
        gpsi: Some("msisdn-491700000001".to_string()),
        amf_id: amf.to_string(),
        sent: Some(7),
        etag: "\"e\"".to_string(),
        management: Management {
            mo: true,
            mt_barred: true,
            ..Management::default()
        },
        subscription: Some(Subscription {
            id: "s1".to_string(),
            reference: format!("ref-{amf}"),
            token: "secret".to_string(),
            udm: Some(("192.0.2.1".to_string(), 80)),
            expiry: Some(Expiry {
                at: 2000,
                renew_at: 1000,
            }),
        }),
        reachability: Some(Subscription {
            id: "o1".to_string(),
            reference: format!("order-{amf}"),
            token: "other".to_string(),
            udm: None,
            expiry: None,
        }),
    }
}

/// A file from before there were orders.
#[tokio::test]
async fn a_context_without_an_order_is_read() {
    let mut old = json!(ue("a"));
    old.as_object_mut().unwrap().remove("reachability");
    let (_dir, path) = path();
    std::fs::write(&path, with_record(json!({"t": UE, "k": SUPI, "v": old}))).expect("written");
    let store = Store::open(Some(&path), Limits::default());
    let wanted = UeContext {
        reachability: None,
        ..ue("a")
    };
    assert!(store.get(SUPI) == Some(wanted));
}

#[tokio::test]
async fn an_order_is_found_with_its_own_token_until_it_ends() {
    let store = Store::open(None, Limits::default());
    store.put(SUPI, ue("a")).await.expect("kept");
    let of = |reference, token| store.subscriber_of(About::Reachability, reference, token);
    assert_eq!(of("order-a", "other").as_deref(), Some(SUPI));
    assert_eq!(of("order-a", "secret"), None);
    assert_eq!(of("ref-a", "other"), None);
    assert_eq!(of("ref-a", "secret"), None);
    let mut none = ue("a");
    none.reachability = None;
    store.put(SUPI, none).await.expect("kept");
    assert_eq!(of("order-a", "other"), None);
}

fn path() -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("smsf-state.json");
    (dir, path)
}

#[tokio::test]
async fn a_context_is_there_after_a_restart_and_a_removed_one_is_not() {
    let (_dir, path) = path();
    let store = Store::open(Some(&path), Limits::default());
    store.put(SUPI, ue("a")).await.expect("kept");
    store
        .put("imsi-999700000000002", ue("b"))
        .await
        .expect("kept");
    store.remove("imsi-999700000000002").await.expect("kept");
    // On disk before the answer, and not only when the store ends.
    let text = std::fs::read_to_string(&path).expect("a file");
    assert!(text.contains(SUPI));
    drop(store);
    let store = Store::open(Some(&path), Limits::default());
    assert!(store.get(SUPI) == Some(ue("a")));
    assert_eq!(store.count(), 1);
    assert_eq!(
        store
            .subscriber_of(About::Data, "ref-a", "secret")
            .as_deref(),
        Some(SUPI)
    );
    assert_eq!(store.subscriber_of(About::Data, "ref-b", "secret"), None);
    // What is removed has left the file with the compaction at the start.
    for _ in 0..200 {
        let text = std::fs::read_to_string(&path).expect("a file");
        if !text.contains("000000002") {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the removed context is still in the file");
}

#[tokio::test]
async fn a_subscription_is_found_with_its_token_only_and_until_it_is_replaced() {
    let store = Store::open(None, Limits::default());
    store.put(SUPI, ue("a")).await.expect("kept");
    assert_eq!(
        store
            .subscriber_of(About::Data, "ref-a", "secret")
            .as_deref(),
        Some(SUPI)
    );
    assert_eq!(store.subscriber_of(About::Data, "ref-a", "secreT"), None);
    store.put(SUPI, ue("b")).await.expect("kept");
    assert_eq!(store.subscriber_of(About::Data, "ref-a", "secret"), None);
    assert_eq!(
        store
            .subscriber_of(About::Data, "ref-b", "secret")
            .as_deref(),
        Some(SUPI)
    );
}

#[tokio::test]
async fn a_file_that_cannot_be_read_stays_and_no_context_is_taken() {
    let wrong = [
        "{\"amf\": 1}\n".to_string(),
        "no state log\nat all\n".to_string(),
        with_record(json!({"t": "other", "k": "x", "v": 1})),
        with_record(json!({"t": UE, "k": SUPI, "v": {"gpsi": 5}})),
    ];
    for text in wrong {
        let (_dir, path) = path();
        std::fs::write(&path, &text).expect("written");
        let store = Store::open(Some(&path), Limits::default());
        assert_eq!(store.count(), 0);
        assert_eq!(store.put(SUPI, ue("a")).await, Err(NotKept), "{text}");
        assert!(store.get(SUPI).is_none());
        drop(store);
        assert_eq!(std::fs::read_to_string(&path).expect("a file"), text);
    }
}

/// The text of a state file with this record.
fn with_record(op: Value) -> String {
    let (_dir, path) = path();
    let (mut log, _) = StateLog::open(&path).expect("a log");
    log.append(&[op]).expect("written");
    std::fs::read_to_string(&path).expect("a file")
}

#[tokio::test]
async fn a_change_that_cannot_be_written_is_not_made() {
    let (queue, writes) = mpsc::channel::<Write>();
    let thread = std::thread::spawn(move || {
        for write in writes {
            let _ = write.done.send(Err(NotKept));
        }
    });
    let store = Store {
        contexts: Mutex::default(),
        messages: Messages::default(),
        kept: Kept::InFile(Writer {
            queue: Some(queue),
            thread: Some(thread),
        }),
    };
    store.lock().put(SUPI.to_string(), ue("a"));
    assert_eq!(store.put(SUPI, ue("b")).await, Err(NotKept));
    assert_eq!(store.remove(SUPI).await, Err(NotKept));
    assert!(store.get(SUPI) == Some(ue("a")));
}

/// The writer itself: an append that fails is told, and the next one that succeeds is kept.
#[tokio::test]
async fn a_failed_write_is_told_and_does_not_come_back() {
    let (_dir, path) = path();
    let store = Store::open(Some(&path), Limits::default());
    store.put(SUPI, ue("a")).await.expect("kept");
    let good = std::fs::read(&path).expect("a file");
    // The log does not write to a file that is not its own any more.
    std::fs::remove_file(&path).expect("removed");
    std::fs::create_dir(&path).expect("a directory in its place");
    let refused = store.put("imsi-999700000000002", ue("b")).await;
    std::fs::remove_dir(&path).expect("removed");
    std::fs::write(&path, &good).expect("back");
    drop(store);
    let count = Store::open(Some(&path), Limits::default()).count();
    assert_eq!((refused, count), (Err(NotKept), 1));
}

/// The state log is due for compaction at 8 MiB over the size of what counts.
#[tokio::test]
async fn many_changes_of_one_context_do_not_grow_the_file_without_end() {
    let (_dir, path) = path();
    let store = Store::open(Some(&path), Limits::default());
    let mut long = ue("a");
    long.gpsi = Some(format!("extid-{}@example.org", "x".repeat(300_000)));
    for _ in 0..40 {
        store.put(SUPI, long.clone()).await.expect("kept");
    }
    drop(store);
    let size = std::fs::metadata(&path).expect("a file").len();
    assert!(size < 9_500_000, "{size}");
    assert!(Store::open(Some(&path), Limits::default()).get(SUPI) == Some(long));
}

/// The record of a message that has left stays in the log until the file is written anew.
#[tokio::test]
async fn the_text_of_a_message_that_has_left_leaves_the_file_in_time() {
    use crate::messages::{Kind, Message, Taken};
    let (_dir, path) = path();
    let within = Duration::from_millis(300);
    let store = Store::open_with(Some(&path), Limits::default(), within);
    store.put(SUPI, ue("a")).await.expect("kept");
    let text = |number: u8| Message {
        kind: Kind::Submit,
        to: "imsi-999700000000002".to_string(),
        from: Some((SUPI.to_string(), "491700000001".to_string())),
        tpdu: [&[1, number][..], b"meet at noon"].concat(),
        stored_at: 1000,
        ends_at: 2000,
        attempts: 0,
        next_at: 1000,
    };
    let is_there = |number: u8| {
        let file = std::fs::read_to_string(&path).expect("a file");
        file.contains(&hex::encode(text(number).tpdu))
    };
    for number in [1, 2] {
        let taken = store.take(text(number)).await;
        assert_eq!(taken, Ok(Taken::Stored(u64::from(number))));
        assert!(is_there(number));
    }
    let began = Instant::now();
    store.finish(1).await.expect("written");
    // Other changes in the meantime do not put it off.
    while is_there(1) {
        assert!(began.elapsed() < within * 10, "still there");
        store.put(SUPI, ue("b")).await.expect("kept");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(is_there(2));
    drop(store);
    let store = Store::open(Some(&path), Limits::default());
    let (id, message) = store
        .messages
        .first_for("imsi-999700000000002")
        .expect("it");
    assert!(id == 2 && message == text(2));
    assert!(store.get(SUPI) == Some(ue("b")));
}
