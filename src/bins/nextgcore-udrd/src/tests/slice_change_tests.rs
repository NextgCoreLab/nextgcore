//! #3971: the mark of a change of the subscribed slices, and its acknowledgement.

use super::*;
use nextgcore_dbi::mongodb::bson::{doc, Document};
use nextgcore_dbi::test_store::provision_subscriber_document;
use nextgcore_udrd::slice_change::{acknowledge, forget, mark, COLLECTION};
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
    let dbi = DbiTestStore::enable().await;
    let supi = "imsi-001019900039711";
    let put = |ack: Value| {
        let client = &client;
        async move { client.put_json(&ack_path(supi), &ack).await.unwrap() }
    };
    let now = json!("2026-12-30T08:00:00Z");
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

    // A subscriber that is gone, and one that comes with the same SUPI.
    drop(dbi);
    let _dbi = DbiTestStore::enable().await;
    provision("imsi-001019900039719", slices(&[1]));
    let path = data_store::provisioned_data_path(supi, "am-data");
    assert_eq!(client.get(&path).await.unwrap().status, 404);
    assert!(data_store::store().doc_get(COLLECTION, supi).is_none());
    provision(supi, slices(&[7]));
    assert_eq!(mark_in_answers(&client, supi).await, Value::Null);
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
    other.extend(slices(&[1, 2]));
    provision(supi, other);
    assert_eq!(am_data_watch_pass().await, 1);
    let told = drain(&mut rx)[0]["notifyItems"][0]["changes"].clone();
    assert!(told[0]["newValue"][TIME].is_string(), "{told}");
    remove_watchers_of(supi);
    for server in [udr, listener, udm] {
        server.stop().await.expect("stop");
    }
}

/// The mark, and what the slices were, are in the state file: a change while the UDR is down is
/// found, and an acknowledged one stays so.
#[test]
fn the_mark_survives_a_restart_3971() {
    let name = format!("udr-3971-{}.json", std::process::id());
    let path = std::env::temp_dir().join(name);
    let open = || data_store::UdrDataStore::with_state_path(&path);
    let of = |sst: u8| json!({ "defaultSingleNssais": [{ "sst": sst }] });
    let (one, two, three) = (of(1), of(2), of(3));
    let supi = "imsi-001019900039713";
    assert_eq!(mark(&open(), supi, Some(&one)), None);
    let time = mark(&open(), supi, Some(&two)).expect("changed while it was down");
    let udr = open();
    assert_eq!(mark(&udr, supi, Some(&two)), Some(time.clone()));
    assert!(acknowledge(&udr, supi, ack(&json!(time))));
    drop(udr);
    let udr = open();
    assert_eq!(mark(&udr, supi, Some(&two)), None);
    let next = mark(&udr, supi, Some(&three)).expect("a change");
    assert_ne!(next, time, "also in the same second");
    assert_eq!(mark(&udr, supi, None), None, "no slices");
    forget(&udr, supi);
    assert!(!acknowledge(&udr, supi, ack(&json!(next))));
    drop(udr);
    let _ = std::fs::remove_file(&path);
}
