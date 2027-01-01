use super::*;

const ANNA: &str = "imsi-999700000000001";
const BEN: &str = "imsi-999700000000002";
const CARL: &str = "imsi-999700000000003";

fn sms(from: &str, to: &str, text: &[u8], now: i64) -> Message {
    Message {
        kind: Kind::Submit,
        to: to.to_string(),
        from: Some((from.to_string(), "491700000001".to_string())),
        tpdu: [&[0x01][..], text].concat(),
        stored_at: now,
        ends_at: now + 86_400,
        attempts: 0,
        next_at: now,
    }
}

fn store(per_receiver: usize, per_sender: usize, total: usize) -> Store {
    let limits = Limits {
        per_receiver,
        per_sender,
        total,
        ..Limits::default()
    };
    Store::open(None, limits)
}

#[tokio::test]
async fn the_messages_of_a_receiver_stay_in_their_order() {
    let store = Store::open(None, Limits::default());
    for (to, text) in [(BEN, b"1"), (CARL, b"2"), (BEN, b"3")] {
        store.take(sms(ANNA, to, text, 0)).await.expect("taken");
    }
    assert_eq!(store.messages.count(), 3);
    let (first, message) = store.messages.first_for(BEN).expect("a message");
    assert_eq!(message.tpdu, b"\x011");
    store.finish(first).await.expect("kept");
    let (second, message) = store.messages.first_for(BEN).expect("a message");
    assert_eq!(message.tpdu, b"\x013");
    store.finish(second).await.expect("kept");
    assert!(store.messages.first_for(BEN).is_none());
    assert!(store.messages.first_for(CARL).is_some());
}

#[tokio::test]
async fn a_limit_is_for_the_receiver_the_sender_and_all() {
    for (limits, second) in [
        ((1, 9, 9), sms(CARL, BEN, b"2", 0)),
        ((9, 1, 9), sms(ANNA, CARL, b"2", 0)),
        ((9, 9, 1), sms(CARL, ANNA, b"2", 0)),
    ] {
        let store = store(limits.0, limits.1, limits.2);
        store.take(sms(ANNA, BEN, b"1", 0)).await.expect("taken");
        assert_eq!(store.take(second.clone()).await, Err(NotTaken::Full));
        // The first one makes room.
        store.finish(1).await.expect("kept");
        assert!(store.take(second).await.is_ok());
    }
    let store = store(1, 1, 2);
    store.take(sms(ANNA, BEN, b"1", 0)).await.expect("taken");
    let other = store.take(sms(CARL, ANNA, b"1", 0)).await;
    assert!(other.is_ok());
}

/// TS 23.040 §9.2.3.25: the sender may set TP-RD when it sends the message again.
#[tokio::test]
async fn a_repetition_is_known_for_ten_minutes_and_not_stored() {
    let store = Store::open(None, Limits::default());
    store.take(sms(ANNA, BEN, b"1", 1000)).await.expect("taken");
    let mut again = sms(ANNA, BEN, b"1", 1599);
    assert_eq!(store.take(again.clone()).await, Ok(Taken::Repeated(1000)));
    again.tpdu[0] |= REJECT_DUPLICATES;
    assert_eq!(store.take(again.clone()).await, Ok(Taken::Repeated(1000)));
    // Also when it has been delivered.
    store.finish(1).await.expect("kept");
    assert_eq!(store.take(again.clone()).await, Ok(Taken::Repeated(1000)));
    assert_eq!(store.messages.count(), 0);
    // Another text, another sender, and the same one later are new.
    for new in [
        sms(ANNA, BEN, b"2", 1599),
        sms(CARL, BEN, b"1", 1599),
        sms(ANNA, BEN, b"1", 1600),
    ] {
        assert!(matches!(store.take(new).await, Ok(Taken::Stored(_))));
    }
    // Two reports can be the same.
    let report = Message {
        kind: Kind::StatusReport,
        from: None,
        ..sms(ANNA, BEN, b"r", 1599)
    };
    for _ in 0..2 {
        let taken = store.take(report.clone()).await;
        assert!(matches!(taken, Ok(Taken::Stored(_))));
    }
}

#[tokio::test]
async fn an_attempt_that_failed_is_followed_by_the_next_one_later_each_time() {
    let store = Store::open(None, Limits::default());
    store.take(sms(ANNA, BEN, b"1", 0)).await.expect("taken");
    assert_eq!(store.messages.due(0), [BEN]);
    let mut now = 0;
    for minutes in [1, 5, 15, 60, 60] {
        store.postpone(1, now).await.expect("kept");
        let next = now + minutes * 60;
        assert!(store.messages.due(next - 1).is_empty(), "{minutes}");
        assert_eq!(store.messages.due(next), [BEN], "{minutes}");
        now = next;
    }
    store.take(sms(CARL, BEN, b"2", now)).await.expect("taken");
    assert_eq!(store.messages.due(now), [BEN]);
    assert!(store.messages.too_old(86_399).is_empty());
    assert_eq!(store.messages.too_old(86_400).len(), 1);
}

#[tokio::test]
async fn what_waits_is_there_after_a_restart_with_its_times_and_its_repetition() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("state");
    let store = Store::open(Some(&path), Limits::default());
    store.take(sms(ANNA, BEN, b"1", 1000)).await.expect("taken");
    store.take(sms(ANNA, BEN, b"2", 1000)).await.expect("taken");
    store.postpone(2, 1000).await.expect("kept");
    store.finish(1).await.expect("kept");
    drop(store);
    let store = Store::open(Some(&path), Limits::default());
    let (id, message) = store.messages.first_for(BEN).expect("a message");
    assert_eq!((id, message.attempts, message.next_at), (2, 1, 1060));
    let again = store.take(sms(ANNA, BEN, b"2", 1100)).await;
    assert_eq!(again, Ok(Taken::Repeated(1000)));
    let next = store.take(sms(ANNA, BEN, b"3", 1100)).await;
    assert_eq!(next, Ok(Taken::Stored(3)));
}

#[tokio::test]
async fn a_message_that_cannot_be_kept_is_not_taken_and_leaves_no_trace() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("state");
    std::fs::write(&path, "no state log\n").expect("written");
    let store = Store::open(Some(&path), Limits::default());
    for _ in 0..2 {
        let taken = store.take(sms(ANNA, BEN, b"1", 0)).await;
        assert_eq!(taken, Err(NotTaken::NotKept));
    }
    assert_eq!(store.messages.count(), 0);
}

/// It must not be delivered before it is in the file: the sender may still get an error.
#[tokio::test]
async fn a_message_that_is_not_written_yet_only_counts_for_the_limits() {
    let store = store(1, 9, 9);
    assert!(store.messages.reserve(&sms(ANNA, BEN, b"1", 0)).is_ok());
    assert!(store.messages.first_for(BEN).is_none());
    assert!(store.messages.due(i64::MAX).is_empty());
    assert!(store.messages.too_old(i64::MAX).is_empty());
    let second = store.take(sms(CARL, BEN, b"2", 0)).await;
    assert_eq!(second, Err(NotTaken::Full));
}

/// The ones behind it would only page a UE again that did not answer.
#[tokio::test]
async fn the_first_message_says_when_its_receiver_is_tried() {
    let store = Store::open(None, Limits::default());
    for (to, text) in [(BEN, b"1"), (BEN, b"2"), (CARL, b"3")] {
        store.take(sms(ANNA, to, text, 0)).await.expect("taken");
    }
    store.postpone(1, 0).await.expect("kept");
    assert_eq!(store.messages.due(0), [CARL]);
    assert_eq!(store.messages.due(60), [BEN, CARL]);
    store.finish(1).await.expect("kept");
    assert_eq!(store.messages.due(0), [BEN, CARL]);
}
