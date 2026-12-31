//! #3971: the mark of a change of the subscribed slices, and its acknowledgement.

use super::*;
use nextgcore_dbi::given_slices::{forget_given_slices, given_slices};
use nextgcore_dbi::mongodb::bson::{doc, Document};
use nextgcore_dbi::test_store::provision_subscriber_document;
use nextgcore_dbi::test_store::GIVEN_SLICES_WRITES;
use serde_json::Value;

const TIME: &str = "provisioningTime";

fn slices(ssts: &[i32]) -> Document {
    let slices = ssts.iter().map(|sst| {
        doc! { "sst": *sst, "default_indicator": true }
    });
    doc! { "slice": slices.collect::<Vec<_>>() }
}

fn provision(supi: &str, members: Document) {
    let mut record = ambr_document(&supi[5..], 1, 2);
    record.extend(members);
    provision_subscriber_document(supi, record);
}

fn ack_path(supi: &str) -> String {
    format!("/nudr-dr/v2/subscription-data/{supi}/ue-update-confirmation-data/subscribed-snssais")
}

fn ack(time: &Value) -> Value {
    json!({ TIME: time, "ueUpdateStatus": "ACK_RECEIVED" })
}

/// The mark in each answer with the slices: it is the same in all.
async fn mark_in_answers(client: &SbiClient, supi: &str) -> Value {
    let all = format!("/nudr-dr/v2/subscription-data/{supi}/provisioned-data");
    let in_plmn = format!("/nudr-dr/v2/subscription-data/{supi}/00101/provisioned-data/am-data");
    let mut marks = Vec::new();
    for (path, nssai) in [
        (format!("{all}/am-data"), "/nssai"),
        (in_plmn, "/nssai"),
        (all, "/amData/nssai"),
    ] {
        let resp = client.get(&path).await.expect("GET");
        assert_eq!(resp.status, 200, "{path}");
        let nssai = json_of(&resp).pointer(nssai).expect("slices").clone();
        marks.push(nssai[TIME].clone());
    }
    assert!(marks.iter().all(|mark| *mark == marks[0]), "{marks:?}");
    marks.remove(0)
}

/// Nobody is subscribed to the subscriber, as while its UE is not registered. A change is marked
/// at the next read, until that one is acknowledged; a new subscriber has no mark.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_that_nobody_was_told_of_is_marked_3971() {
    let (udr, client, listener, _, _rx) = start_udr_and_listener().await;
    let _dbi = DbiTestStore::enable().await;
    let supi = "imsi-001019900039711";
    let put = |ack: Value| {
        let client = &client;
        async move { client.put_json(&ack_path(supi), &ack).await.unwrap() }
    };
    let now = json!("2026-12-30T08:00:00Z");
    provision("imsi-001019900039719", slices(&[1]));
    assert_eq!(put(ack(&now)).await.status, 404, "not known yet");
    provision(supi, slices(&[1]));
    assert_eq!(
        mark_in_answers(&client, supi).await,
        Value::Null,
        "a new one"
    );
    let resp = client.get(&ack_path(supi)).await.unwrap();
    assert_eq!(resp.status, 404, "no acknowledgement");
    let mut other = slices(&[1]);
    other.insert("msisdn", vec!["4917751"]);
    provision(supi, other);
    assert_eq!(
        mark_in_answers(&client, supi).await,
        Value::Null,
        "another member"
    );

    provision(supi, slices(&[1, 2]));
    let first = mark_in_answers(&client, supi).await;
    assert!(first.is_string());
    assert_eq!(
        mark_in_answers(&client, supi).await,
        first,
        "until it is acknowledged"
    );
    provision(supi, slices(&[2, 1]));
    assert_eq!(
        mark_in_answers(&client, supi).await,
        first,
        "the order is no change"
    );
    provision(supi, slices(&[1, 3]));
    let second = mark_in_answers(&client, supi).await;
    let epoch = |time: &Value| nextgcore_sbi::datetime::rfc3339_to_epoch(time.as_str().unwrap());
    assert!(epoch(&first) < epoch(&second), "{first} {second}");

    assert_eq!(put(ack(&first)).await.status, 204);
    assert_eq!(
        mark_in_answers(&client, supi).await,
        second,
        "of the change before"
    );
    let not_yet = json!({ TIME: second, "ueUpdateStatus": "WAITING_FOR_ACK" });
    assert_eq!(put(not_yet.clone()).await.status, 204);
    assert_eq!(mark_in_answers(&client, supi).await, second);
    let resp = client.get(&ack_path(supi)).await.unwrap();
    assert_eq!((resp.status, json_of(&resp)), (200, not_yet));
    for _ in 0..2 {
        assert_eq!(put(ack(&second)).await.status, 204);
        assert_eq!(mark_in_answers(&client, supi).await, Value::Null);
    }
    let resp = client.get(&ack_path(supi)).await.unwrap();
    assert_eq!(json_of(&resp), ack(&second));

    for (body, cause) in [
        (json!({}), "MANDATORY_IE_MISSING"),
        (json!([]), "MANDATORY_IE_MISSING"),
        (json!({ TIME: now }), "MANDATORY_IE_MISSING"),
        (ack(&json!(5)), "MANDATORY_IE_INCORRECT"),
        (ack(&json!("today")), "MANDATORY_IE_INCORRECT"),
        (
            json!({ TIME: now, "ueUpdateStatus": "YES" }),
            "MANDATORY_IE_INCORRECT",
        ),
    ] {
        let resp = put(body.clone()).await;
        let told = (resp.status, json_of(&resp)["cause"].clone());
        assert_eq!(told, (400, json!(cause)), "{body}");
    }
    let resp = client.delete(&ack_path(supi)).await.unwrap();
    assert_eq!(resp.status, 405);
    let other = ack_path(supi).replace("subscribed-snssais", "other");
    assert_eq!(client.get(&other).await.unwrap().status, 404);
    let resp = client.get(&ack_path(supi)).await.unwrap();
    assert_eq!(json_of(&resp), ack(&second), "a refused one is not kept");

    // A subscriber that is gone.
    let of_gone = "imsi-001019900039710";
    provision(of_gone, slices(&[1]));
    mark_in_answers(&client, of_gone).await;
    assert!(given_slices(of_gone).expect("read").is_some());
    nextgcore_dbi::test_store::remove_subscriber_document(of_gone);
    let path = data_store::provisioned_data_path(of_gone, "am-data");
    assert_eq!(client.get(&path).await.unwrap().status, 404);
    assert_eq!(given_slices(of_gone).expect("read"), None);
    udr.stop().await.expect("stop");
    listener.stop().await.expect("stop");
}

/// The notification of a change has the mark that the answers have, in the new slices only. Its
/// end is not told, and a change of another member has none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_notification_has_the_mark_3971() {
    let (udr, client, listener, _, _rx) = start_udr_and_listener().await;
    let _dbi = DbiTestStore::enable().await;
    let supi = "imsi-001019900039712";
    provision(supi, slices(&[1]));
    let (udm, port, mut rx) = status_listener(204).await;
    subscribe_am_data(&client, supi, port).await;
    am_data_watch_pass().await;
    assert!(drain(&mut rx).is_empty());

    provision(supi, slices(&[1, 2]));
    assert_eq!(am_data_watch_pass().await, 1);
    let told = drain(&mut rx)[0]["notifyItems"][0]["changes"].clone();
    assert_eq!(told.as_array().map(Vec::len), Some(1), "{told}");
    let time = told[0]["newValue"][TIME].clone();
    assert!(time.is_string(), "{told}");
    assert_eq!(told[0]["origValue"].get(TIME), None);
    assert_eq!(mark_in_answers(&client, supi).await, time);

    let mut other = slices(&[1, 2]);
    other.insert("msisdn", vec!["4917752"]);
    provision(supi, other.clone());
    assert_eq!(am_data_watch_pass().await, 1);
    let told = drain(&mut rx)[0]["notifyItems"][0]["changes"].clone();
    assert_eq!(told.as_array().map(Vec::len), Some(1), "{told}");
    assert_eq!(told[0]["path"], "/gpsis");
    assert!(!told.to_string().contains(TIME), "{told}");

    let resp = client.put_json(&ack_path(supi), &ack(&time)).await.unwrap();
    assert_eq!(resp.status, 204);
    assert_eq!(am_data_watch_pass().await, 0);
    assert!(drain(&mut rx).is_empty());

    // The slices go, and come back.
    other.remove("slice");
    provision(supi, other.clone());
    assert_eq!(am_data_watch_pass().await, 1);
    let told = drain(&mut rx)[0]["notifyItems"][0]["changes"].clone();
    assert_eq!(told[0]["op"], "REMOVE");
    assert_eq!(
        mark_at_a_udr(supi, None).await,
        None,
        "there is nothing to mark"
    );
    other.extend(slices(&[1, 2]));
    other.insert("msisdn", vec!["4917753"]);
    provision(supi, other);
    assert_eq!(am_data_watch_pass().await, 1);
    let told = drain(&mut rx)[0]["notifyItems"][0]["changes"].clone();
    let new = |path: &str| {
        let mut changes = told.as_array().expect("changes").iter();
        let change = changes.find(|change| change["path"] == path);
        change.expect("changed")["newValue"].clone()
    };
    assert!(new("/nssai")[TIME].is_string(), "{told}");
    assert_eq!(new("/gpsis"), json!(["msisdn-4917753"]), "no slices");
    remove_watchers_of(supi);
    for server in [udr, listener, udm] {
        server.stop().await.expect("stop");
    }
}

/// The mark of a read by one of the UDRs.
async fn mark_at_a_udr(supi: &str, told: Option<Value>) -> Option<String> {
    let read = nextgcore_udrd::slice_change::record_with_mark(supi, told, nssai_of);
    read.await.expect("read").1
}

/// All UDRs at a database give one change one time, also when they find it at once, and one that
/// reads while the slices change does not take the old ones for another change.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn one_change_has_one_time_at_all_udrs_3971() {
    let _dbi = DbiTestStore::enable().await;
    let supi = "imsi-001019900039713";
    provision(supi, slices(&[1]));
    assert_eq!(mark_at_a_udr(supi, None).await, None);
    let mut last = None;
    for change in 0..60 {
        let writes = GIVEN_SLICES_WRITES.load(Ordering::SeqCst);
        let mut udrs = tokio::task::JoinSet::new();
        for _ in 0..8 {
            udrs.spawn(async move {
                let mut marks = Vec::new();
                for _ in 0..6 {
                    marks.push(mark_at_a_udr(supi, None).await);
                }
                marks
            });
        }
        provision(supi, slices(&[1, 2 + change % 2]));
        let marks = udrs.join_all().await.concat();
        let new = mark_at_a_udr(supi, None).await;
        assert!(new.is_some() && new != last, "{change}");
        let known = |mark: &Option<String>| *mark == new || *mark == last;
        assert!(
            marks.iter().all(known),
            "{change}: {marks:?} {last:?} {new:?}"
        );
        let writes = GIVEN_SLICES_WRITES.load(Ordering::SeqCst) - writes;
        assert_eq!(
            writes, 1,
            "{change}: a read without a change writes nothing"
        );
        last = new;
    }
}

/// Another UDR finds the change between the read and the write of this one: its time counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_time_of_the_faster_udr_counts_3971() {
    const SUPI: &str = "imsi-001019900039716";
    const LATER: i64 = 4_000_000_000;
    fn after_another(data: &nextgcore_dbi::types::NextgcoreSubscriptionData) -> Option<Value> {
        let old = given_slices(SUPI).expect("read").expect("kept");
        if old.changed_at.is_none() {
            let new = nextgcore_dbi::given_slices::GivenSlices {
                nssai: json!({ "defaultSingleNssais": [{ "sst": 2 }] }).to_string(),
                changed_at: Some(LATER),
                is_open: true,
                ack: None,
            };
            let replaced = nextgcore_dbi::given_slices::replace_given_slices;
            assert!(replaced(SUPI, Some(&old), &new).expect("written"));
        }
        nssai_of(data)
    }
    let _dbi = DbiTestStore::enable().await;
    provision(SUPI, slices(&[1]));
    assert_eq!(mark_at_a_udr(SUPI, None).await, None);
    provision(SUPI, slices(&[2]));
    let read = nextgcore_udrd::slice_change::record_with_mark(SUPI, None, after_another);
    let time = read.await.expect("read").1.expect("a mark");
    assert_eq!(
        nextgcore_sbi::datetime::rfc3339_to_epoch(&time),
        Some(LATER as u64)
    );
}

/// A UDR that is new to the subscribers takes the slices that it finds for given. But a consumer
/// that was told others before learns of the change, with its mark.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_udr_marks_no_slices_that_it_finds_3971() {
    let (udr, client, listener, _, _rx) = start_udr_and_listener().await;
    let _dbi = DbiTestStore::enable().await;
    let supi = "imsi-001019900039714";
    provision(supi, slices(&[1]));
    let (udm, port, mut rx) = status_listener(204).await;
    subscribe_am_data(&client, supi, port).await;
    // As after an update of the UDR: only its state file is there.
    forget_given_slices(supi).expect("forgotten");
    assert_eq!(am_data_watch_pass().await, 0);
    assert_eq!(mark_in_answers(&client, supi).await, Value::Null);
    forget_given_slices(supi).expect("forgotten");
    provision(supi, slices(&[1, 2]));
    assert_eq!(am_data_watch_pass().await, 1);
    let told = drain(&mut rx)[0]["notifyItems"][0]["changes"][0].clone();
    assert!(told["newValue"][TIME].is_string(), "{told}");
    remove_watchers_of(supi);

    // Nobody knows the slices from before.
    forget_given_slices(supi).expect("forgotten");
    provision(supi, slices(&[1, 3]));
    assert_eq!(mark_in_answers(&client, supi).await, Value::Null);
    for server in [udr, listener, udm] {
        server.stop().await.expect("stop");
    }
}

/// A UDM of an older version does not acknowledge. It is told of each change once, with the slices
/// as before and the mark, which stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_udm_of_an_older_version_is_told_as_before_3971() {
    let (udr, client, listener, _, _rx) = start_udr_and_listener().await;
    let _dbi = DbiTestStore::enable().await;
    let supi = "imsi-001019900039715";
    provision(supi, slices(&[1]));
    let (udm, port, mut rx) = status_listener(204).await;
    subscribe_am_data(&client, supi, port).await;
    let mut before = json!({ "defaultSingleNssais": [{ "sst": 1 }] });
    let mut marks = Vec::new();
    for sst in [2, 3] {
        provision(supi, slices(&[sst]));
        assert_eq!(am_data_watch_pass().await, 1);
        let told = drain(&mut rx)[0]["notifyItems"][0]["changes"].clone();
        let mut new = told[0]["newValue"].clone();
        marks.push(
            new.as_object_mut()
                .expect("slices")
                .remove(TIME)
                .expect("mark"),
        );
        let slices = json!({ "defaultSingleNssais": [{ "sst": sst }] });
        assert_eq!(new, slices);
        assert_eq!(told[0]["origValue"], before);
        assert_eq!(told.as_array().map(Vec::len), Some(1));
        before = slices;
        for _ in 0..3 {
            assert_eq!(am_data_watch_pass().await, 0);
            assert_eq!(mark_in_answers(&client, supi).await, *marks.last().unwrap());
        }
        assert!(drain(&mut rx).is_empty());
    }
    assert_ne!(marks[0], marks[1]);
    remove_watchers_of(supi);
    for server in [udr, listener, udm] {
        server.stop().await.expect("stop");
    }
}
