//! The mark of a change of the subscribed slices that the UE has not acknowledged (#3971): the
//! `provisioningTime` of the `Nssai` (TS 29.503 Table 6.1.6.2.2-1), and the resource
//! `ue-update-confirmation-data/subscribed-snssais` that ends it (TS 29.505 §5.2.25B).
//!
//! The subscriber record is changed by whoever provisions it, and does not say when. So the
//! slices are compared with the ones given last whenever they are read: for an NF, or by the
//! provisioning watch. A change while the UE is not registered is found at its next
//! registration. The first read of a subscriber marks nothing.

use crate::data_store::{DocRef, UdrDataStore};
use serde_json::{json, Value};

/// The documents by SUPI: `nssai` as given last, `provisioningTime` of its last change,
/// `isOpen` until the UE has acknowledged that one, and `ack`, the resource.
pub const COLLECTION: &str = "subscribed-snssais";

const TIME: &str = "provisioningTime";

/// `value` with its arrays in one order: the order of the slices is no change.
fn in_order(value: &Value) -> Value {
    match value {
        Value::Array(list) => {
            let mut list: Vec<Value> = list.iter().map(in_order).collect();
            list.sort_by_cached_key(Value::to_string);
            list.into()
        }
        Value::Object(members) => {
            let members = members.iter().map(|(k, v)| (k.clone(), in_order(v)));
            Value::Object(members.collect())
        }
        other => other.clone(),
    }
}

fn open_time(doc: &Value) -> Option<String> {
    let time = doc[TIME].as_str().filter(|_| doc["isOpen"] == true);
    time.map(str::to_string)
}

fn epoch(time: &Value) -> Option<u64> {
    nextgcore_sbi::datetime::rfc3339_to_epoch(time.as_str()?)
}

/// The mark of the slices of `supi`, which are `nssai` now. `None` when the UE has them, or has
/// none.
pub fn mark(ds: &UdrDataStore, supi: &str, nssai: Option<&Value>) -> Option<String> {
    let now = nssai.map_or(Value::Null, in_order);
    if let Some(doc) = ds.doc_get(COLLECTION, supi) {
        if doc["nssai"] == now {
            return open_time(&doc);
        }
    }
    let changed = ds.update(DocRef::Doc(COLLECTION, supi), |doc| {
        let Some(doc) = doc else {
            return Ok(json!({ "nssai": now }));
        };
        if doc["nssai"] == now {
            return Err(open_time(doc));
        }
        let mut doc = doc.clone();
        doc["isOpen"] = (!now.is_null()).into();
        if !now.is_null() {
            // Never the time of the change before, whose acknowledgement may still come.
            let clock = nextgcore_sbi::datetime::now_epoch_secs();
            let time = epoch(&doc[TIME]).map_or(clock, |before| clock.max(before + 1));
            doc[TIME] = nextgcore_sbi::datetime::epoch_to_rfc3339(time).into();
        }
        doc["nssai"] = now;
        Ok(doc)
    });
    match changed {
        Ok((doc, _)) => open_time(&doc),
        Err(mark) => mark,
    }
}

/// `am_data` of `supi` with the mark in its slices.
pub fn marked(ds: &UdrDataStore, supi: &str, mut am_data: Value) -> Value {
    if let Some(time) = mark(ds, supi, am_data.get("nssai")) {
        am_data["nssai"][TIME] = time.into();
    }
    am_data
}

/// Put `time` into the new slices in `changes` of the am-data.
pub fn put_into(changes: &mut [Value], time: &str) {
    let of_slices = changes.iter_mut().filter(|c| c["path"] == "/nssai");
    for new in of_slices.filter_map(|change| change.get_mut("newValue")) {
        new[TIME] = time.into();
    }
}

/// Forget `supi`, a subscriber that is gone.
pub fn forget(ds: &UdrDataStore, supi: &str) {
    if ds.doc_get(COLLECTION, supi).is_some() {
        ds.doc_remove(COLLECTION, supi);
    }
}

/// The `NssaiAckData` of `supi`.
pub fn acknowledgement(ds: &UdrDataStore, supi: &str) -> Option<Value> {
    let doc = ds.doc_get(COLLECTION, supi)?;
    doc.get("ack").cloned()
}

/// What `body` lacks to be an `NssaiAckData`: the member, and whether it is there.
pub fn wrong_member(body: &Value) -> Option<(&'static str, bool)> {
    const STATES: [&str; 5] = [
        "NOT_SENT",
        "SENT_NO_ACK_REQUIRED",
        "WAITING_FOR_ACK",
        "ACK_RECEIVED",
        "NEGATIVE_ACK_RECEIVED",
    ];
    let is_state = |s: &Value| s.as_str().is_some_and(|s| STATES.contains(&s));
    for (member, is_right) in [
        (TIME, epoch(&body[TIME]).is_some()),
        ("ueUpdateStatus", is_state(&body["ueUpdateStatus"])),
    ] {
        if !is_right {
            return Some((member, body.get(member).is_some()));
        }
    }
    None
}

/// Store `ack`, an `NssaiAckData`. `ACK_RECEIVED` with the time of the mark ends it; one for an
/// older change does not. False when nothing is known of `supi`.
pub fn acknowledge(ds: &UdrDataStore, supi: &str, ack: Value) -> bool {
    let stored = ds.update(DocRef::Doc(COLLECTION, supi), |doc| {
        let mut doc = doc.ok_or(())?.clone();
        if ack["ueUpdateStatus"] == "ACK_RECEIVED" && epoch(&ack[TIME]) == epoch(&doc[TIME]) {
            doc["isOpen"] = false.into();
        }
        doc["ack"] = ack;
        Ok::<_, ()>(doc)
    });
    stored.is_ok()
}
