//! The time of a change of the subscribed slices that the UE has not acknowledged (#3959), the
//! `provisioningTime` of the `Nssai` (TS 29.503 Table 6.1.6.2.2-1).
//!
//! It tells the AMF that the UE is to be told about the change. So it is in the notification of
//! the change, and in each answer with the slices until the AMF says that the UE has
//! acknowledged them (§5.2.2.6.4). It is kept with the [`Told`] of the SUPI, also when no NF is
//! subscribed any more. The UDR does not know it.

use super::*;

const TIME: &str = "provisioningTime";

/// What `changes` of the am-data do to the slices: `Some(true)` when there are other ones,
/// `Some(false)` when there are none any more.
fn effect(changes: &BySet<Vec<Value>>) -> Option<bool> {
    let of_change = |change: &Value| match change["path"].as_str()? {
        "" => {
            let (old, new) = (&change["origValue"]["nssai"], &change["newValue"]["nssai"]);
            (old != new).then_some(!new.is_null())
        }
        "/nssai" => Some(!change["newValue"].is_null()),
        path => path.starts_with("/nssai/").then_some(true),
    };
    let am_data = changes.get("am-data")?;
    am_data.iter().filter_map(of_change).next_back()
}

/// Note a change of the slices in `told`. The time for the notification of `changes`, `None`
/// without such a change.
pub(super) fn note(told: &mut Told, changes: &BySet<Vec<Value>>) -> Option<String> {
    if !effect(changes)? {
        told.slices_changed = None;
        return None;
    }
    let read = nextgcore_sbi::datetime::rfc3339_to_epoch;
    let before = told.slices_changed.as_deref().and_then(read);
    let now = nextgcore_sbi::datetime::now_epoch_secs();
    // Two changes never have the same time: the acknowledgement of the one is not for the other.
    let time = before.map_or(now, |before| now.max(before + 1));
    let time = nextgcore_sbi::datetime::epoch_to_rfc3339(time);
    told.slices_changed = Some(time.clone());
    Some(time)
}

/// Put `time` into the slices in `changes` of the `data_set`.
pub(super) fn put_into(changes: &mut [Value], data_set: &str, time: &str) {
    for change in changes {
        let nssai = match (data_set, change["path"].as_str()) {
            ("am-data", Some("/nssai")) | ("nssai", Some("")) => change.get_mut("newValue"),
            ("am-data", Some("")) => change.pointer_mut("/newValue/nssai"),
            _ => None,
        };
        put(nssai, time);
    }
}

fn put(nssai: Option<&mut Value>, time: &str) {
    if let Some(nssai) = nssai.and_then(Value::as_object_mut) {
        nssai.insert(TIME.to_string(), time.into());
    }
}

/// `am_data`, the text of an answer, with `time` in the slices.
pub(super) fn in_am_data(am_data: String, time: Option<&str>) -> String {
    let Some(time) = time else {
        return am_data;
    };
    let Ok(mut read) = serde_json::from_str::<Value>(&am_data) else {
        return am_data;
    };
    put(read.get_mut("nssai"), time);
    read.to_string()
}

/// The time that `supi`'s UE has not acknowledged. Ask before the UDR is read: a change after
/// that is notified, with its own time.
pub(crate) fn time_of(supi: &str) -> Option<String> {
    told(supi)?.slices_changed
}

/// `nssai` with `time`.
pub(crate) fn in_nssai(mut nssai: Value, time: Option<&str>) -> Value {
    if let Some(time) = time {
        put(Some(&mut nssai), time);
    }
    nssai
}

/// Forget the change of `supi`, a subscriber that is gone.
pub(super) async fn forget(supi: &str) {
    if time_of(supi).is_some() {
        information::change_told(supi, None, |told| told.slices_changed.take().is_some()).await;
    }
}

/// The UE `supi` has acknowledged the change of `time`. A newer one stays.
pub(crate) async fn acknowledged(supi: &str, time: &str) -> bool {
    let mut is_it = false;
    information::change_told(supi, None, |told| {
        let read = nextgcore_sbi::datetime::rfc3339_to_epoch;
        let is_same = |t: &mut String| read(t).is_some() && read(t) == read(time);
        is_it = told.slices_changed.take_if(is_same).is_some();
        is_it
    })
    .await;
    is_it
}
